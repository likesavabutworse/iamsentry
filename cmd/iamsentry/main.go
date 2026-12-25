// Command iamsentry scans IAM policy documents (raw JSON, or ACK
// iam.services.k8s.aws Role/Policy CRDs) against AWS IAM Access Analyzer
// and a local Rego rule engine, and renders the combined findings.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/accessanalyzer"
	"github.com/aws/aws-sdk-go-v2/service/accessanalyzer/types"
	"golang.org/x/sync/errgroup"

	"github.com/likesavabutworse/iamsentry/internal/awsval"
	"github.com/likesavabutworse/iamsentry/internal/denylist"
	"github.com/likesavabutworse/iamsentry/internal/input"
	"github.com/likesavabutworse/iamsentry/internal/policy"
	"github.com/likesavabutworse/iamsentry/internal/render"
	"github.com/likesavabutworse/iamsentry/internal/rules"
	"github.com/likesavabutworse/iamsentry/internal/suppress"
)

// awsCallConcurrency is fixed rather than a flag: the AWS SDK's default
// retryer already absorbs occasional throttling at this scale, and the
// per-object loop in run stays sequential, so this is the only
// concurrency knob in the binary.
const awsCallConcurrency = 8

// suppressAnnotation is the ACK CRD annotation key honored for per-object
// suppressions — see internal/suppress package doc.
const suppressAnnotation = "iamsentry.io/suppress"

// version is set at release build time by GoReleaser's ldflags.
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(version)
		return 0
	}
	if len(args) == 0 || args[0] != "scan" {
		printUsage()
		return 2
	}

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	noAWS := fs.Bool("no-aws", false, "disable the AWS Access Analyzer layer (local Rego checks only)")
	rulesDir := fs.String("rules-dir", "", "directory of additional user-supplied .rego rules")
	threshold := fs.String("fail-on", render.SeverityLow, "minimum severity that causes a non-zero exit (ERROR|HIGH|MEDIUM|LOW|INFO|never)")
	noColor := fs.Bool("no-color", false, "disable ANSI color in output")
	var outputSpecs outputFlag
	fs.Var(&outputSpecs, "o", "output format[=file]: text, sarif, or github (repeatable; at most one without a file, which goes to stdout)")
	fs.Var(&outputSpecs, "output", "same as -o")
	suppressionsPath := fs.String("suppressions", "", "path to a suppressions YAML file (default: "+suppress.DefaultFileName+" in the current directory, if present)")
	ignore := fs.String("ignore", "", "comma-separated rule_ids to ignore for this run (not scoped, not reasoned — for transient local overrides, not for committing)")
	denyListFile := fs.String("deny-list", "", "path to a CheckAccessNotGranted deny-list YAML file — see examples/denylist-example.yaml. No default; off unless given")
	denyListDir := fs.String("deny-list-dir", "", "directory of deny-list YAML files, merged (mutually exclusive with --deny-list)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if !render.IsValidThreshold(*threshold) {
		fmt.Fprintf(os.Stderr, "error: invalid -fail-on %q (want ERROR, HIGH, MEDIUM, LOW, INFO, or never)\n", *threshold)
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: iamsentry scan [flags] <file-or-directory>")
		return 2
	}
	path := fs.Arg(0)
	if len(outputSpecs) == 0 {
		outputSpecs = outputFlag{"text"}
	}
	outputs, err := parseOutputs(outputSpecs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	ctx := context.Background()

	objects, skipped, err := input.Scan(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	for _, s := range skipped {
		fmt.Fprintf(os.Stderr, "skipped %s: %s\n", s.SourceFile, s.Reason)
	}
	if len(objects) == 0 {
		fmt.Fprintln(os.Stderr, "no IAM policy documents, ACK Role/Policy CRDs, or Crossplane IAM resources found")
		return 2
	}

	engine, err := rules.NewEngine(ctx, mustBuiltins(), *rulesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	denyEntries, err := loadDenyList(*denyListFile, *denyListDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var awsClient *awsval.Client
	if !*noAWS {
		cfg, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: loading AWS config (pass --no-aws to skip the Access Analyzer layer): %v\n", err)
			return 2
		}
		awsClient = awsval.NewClient(accessanalyzer.NewFromConfig(cfg))
	} else if len(denyEntries) > 0 {
		fmt.Fprintln(os.Stderr, "warning: --deny-list/--deny-list-dir given with --no-aws — deny-list checks need the AWS layer and will be skipped")
	}

	var results []render.Result
	var annotationEntries []suppress.Entry
	for _, obj := range objects {
		regoIn, err := rules.ToInput(obj)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		violations, err := engine.Evaluate(ctx, regoIn)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error evaluating rules against %s: %v\n", obj.SourceFile, err)
			return 2
		}
		results = append(results, render.FromRego(obj.SourceFile, obj.Name, regoLine(obj), violations)...)

		if awsClient != nil {
			aaResults, err := runAccessAnalyzer(ctx, awsClient, obj)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error calling Access Analyzer for %s: %v\n", obj.SourceFile, err)
				return 2
			}
			results = append(results, aaResults...)

			denyResults, err := runDenyListChecks(ctx, awsClient, obj, denyEntries)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error running deny-list checks for %s: %v\n", obj.SourceFile, err)
				return 2
			}
			results = append(results, denyResults...)
		}

		if ids := obj.Annotations[suppressAnnotation]; ids != "" {
			annotationEntries = append(annotationEntries, suppress.FromAnnotation(splitCommaList(ids), obj.SourceFile, obj.Name)...)
		}
	}

	suppressionSet, err := loadSuppressions(*suppressionsPath, annotationEntries, splitCommaList(*ignore))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	kept, suppressed := suppress.Apply(results, suppressionSet)
	if len(suppressed) > 0 {
		fmt.Fprintf(os.Stderr, "suppressed %d finding(s) (see --suppressions / %s)\n", len(suppressed), suppress.DefaultFileName)
	}

	for _, out := range outputs {
		if err := out.write(os.Stdout, kept, *noColor); err != nil {
			fmt.Fprintf(os.Stderr, "error: writing %s: %v\n", out.format, err)
			return 2
		}
	}
	return render.ExitCode(kept, *threshold)
}

// regoLine picks the line Rego findings are reported at. Violations don't
// say which statement (or, for a Role, which policy document) they came
// from, so a Role's findings point at the object itself.
func regoLine(obj input.Object) int {
	if obj.Kind == input.KindRole {
		return obj.Line
	}
	return obj.DocumentLocation.Line
}

// loadSuppressions merges, in order: an explicit --suppressions file (error
// if given but unreadable), or the default file name in the current
// directory if present (silently absent otherwise); per-object
// iamsentry.io/suppress annotation entries; and the --ignore flag.
func loadSuppressions(explicitPath string, annotationEntries []suppress.Entry, ignoreIDs []string) (suppress.Set, error) {
	var fileEntries []suppress.Entry

	path := explicitPath
	if path == "" {
		if _, err := os.Stat(suppress.DefaultFileName); err == nil {
			path = suppress.DefaultFileName
		}
	}
	if path != "" {
		entries, err := suppress.Load(path)
		if err != nil {
			return suppress.Set{}, err
		}
		fileEntries = entries
	}

	return suppress.NewSet(fileEntries, annotationEntries, suppress.FromIgnoreFlag(ignoreIDs)), nil
}

// loadDenyList loads deny-list entries from exactly one of file or dir; both
// empty means no deny-list checks run at all (the default — see package
// denylist's doc comment for why there's no built-in).
func loadDenyList(file, dir string) ([]denylist.Entry, error) {
	switch {
	case file != "" && dir != "":
		return nil, fmt.Errorf("--deny-list and --deny-list-dir are mutually exclusive")
	case file != "":
		return denylist.Load(file)
	case dir != "":
		return denylist.LoadDir(dir)
	default:
		return nil, nil
	}
}

// outputFlag collects repeated -o/--output occurrences into one slice; both
// flags are registered against the same instance, so either spelling (or a
// mix of both) appends to the same list.
type outputFlag []string

func (o *outputFlag) String() string { return strings.Join(*o, ",") }
func (o *outputFlag) Set(v string) error {
	*o = append(*o, v)
	return nil
}

type output struct{ format, path string }

// parseOutputs is strict up front so a typo fails before the scan runs, not
// after it. Two outputs on stdout would interleave, so only one is allowed.
func parseOutputs(specs []string) ([]output, error) {
	var outs []output
	toStdout := 0
	seenPaths := map[string]string{} // path -> format that claimed it
	for _, s := range specs {
		format, path, _ := strings.Cut(s, "=")
		switch format {
		case "text", "sarif", "github":
		default:
			return nil, fmt.Errorf("-o %q: want text, sarif, or github, optionally as format=file", s)
		}
		if path == "" {
			toStdout++
		} else if other, ok := seenPaths[path]; ok {
			return nil, fmt.Errorf("-o %q: %s already writes to %s; each output needs its own file", s, other, path)
		} else {
			seenPaths[path] = format
		}
		outs = append(outs, output{format, path})
	}
	if toStdout > 1 {
		return nil, errors.New("-o: only one format can go to stdout; give the others a file, e.g. -o sarif=iamsentry.sarif")
	}
	return outs, nil
}

func (o output) write(stdout io.Writer, results []render.Result, noColor bool) (err error) {
	w := stdout
	if o.path != "" {
		f, createErr := os.Create(o.path)
		if createErr != nil {
			return createErr
		}
		// Named return, not a shadowed local: this is what lets the
		// deferred close error join into whatever the switch below returns.
		defer func() { err = errors.Join(err, f.Close()) }()
		w = f
	}
	switch o.format {
	case "sarif":
		return render.WriteSARIF(w, results)
	case "github":
		return render.WriteGitHub(w, results)
	default:
		return render.Write(w, results, useColor(w, noColor))
	}
}

// useColor disables color for NO_COLOR, --no-color, and any writer that
// isn't a terminal — most importantly a file an -o output was sent to,
// which would otherwise end up full of raw ANSI escapes.
func useColor(w io.Writer, disabled bool) bool {
	if disabled || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func splitCommaList(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// runAccessAnalyzer runs ValidatePolicy against every policy document found
// on obj: the trust policy and each inline policy for a Role, or the single
// document for a Policy/RawPolicy. The other three Access Analyzer
// operations aren't called here — see README's "Future extensions".
// locatedDoc pairs a policy document with where it came from, for findings
// that need to report a source line.
type locatedDoc struct {
	doc *policy.Document
	loc input.PolicyLocation
}

// identityPolicyDocuments returns obj's identity-policy documents: the
// single document for a Policy/RawPolicy, or every inline policy for a
// Role. Never a Role's trust policy — that's a resource policy with its
// own distinct handling in runAccessAnalyzer, and deny-list entries are
// about permission grants, not "who can assume this role" (see
// runDenyListChecks's doc comment). Shared so the two callers can't drift
// apart on what "this object's permission documents" means.
func identityPolicyDocuments(obj input.Object) []locatedDoc {
	switch obj.Kind {
	case input.KindRawPolicy, input.KindPolicy:
		return []locatedDoc{{obj.Document, obj.DocumentLocation}}
	case input.KindRole:
		docs := make([]locatedDoc, 0, len(obj.InlinePolicies))
		for name, inline := range obj.InlinePolicies {
			d := inline
			docs = append(docs, locatedDoc{&d, obj.InlinePolicyLocations[name]})
		}
		return docs
	}
	return nil
}

func runAccessAnalyzer(ctx context.Context, c *awsval.Client, obj input.Object) ([]render.Result, error) {
	var (
		all []render.Result
		mu  sync.Mutex
	)

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(awsCallConcurrency)

	check := func(doc *policy.Document, loc input.PolicyLocation, policyType types.PolicyType, resourceType types.ValidatePolicyResourceType) {
		if doc == nil {
			return
		}
		g.Go(func() error {
			raw, err := json.Marshal(doc)
			if err != nil {
				return err
			}
			findings, err := c.ValidatePolicy(gctx, string(raw), policyType, resourceType)
			if err != nil {
				return err
			}
			results := render.FromAccessAnalyzer(obj.SourceFile, obj.Name, loc, findings)
			mu.Lock()
			all = append(all, results...)
			mu.Unlock()
			return nil
		})
	}

	if obj.Kind == input.KindRole {
		// A trust policy has no Resource element by design — telling
		// ValidatePolicy it's specifically a role trust policy (rather than
		// a generic resource policy) is what suppresses the otherwise
		// spurious MISSING_RESOURCE finding. Confirmed against a live
		// account: omitting this fired MISSING_RESOURCE on a standard,
		// valid EKS Pod Identity trust policy.
		check(obj.AssumeRolePolicy, obj.AssumeRolePolicyLocation, types.PolicyTypeResourcePolicy, types.ValidatePolicyResourceTypeRoleTrust)
	}
	for _, ld := range identityPolicyDocuments(obj) {
		check(ld.doc, ld.loc, types.PolicyTypeIdentityPolicy, "")
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return all, nil
}

// runDenyListChecks runs CheckAccessNotGranted once per deny-list entry
// against every inline policy for a Role, or the single document for a
// Policy/RawPolicy — never against a Role's trust policy, since deny-list
// entries are about permissions grants, not "who can assume this role"
// (mirrors the same scoping choice the built-in Rego rules make). Always
// IDENTITY_POLICY: neither an inline policy nor a bare Policy/RawPolicy
// document is a resource-based policy in this tool's input model.
//
// Each entry is its own API call, deliberately: CheckAccessNotGranted
// returns one aggregate PASS/FAIL per call, not one result per Access
// object in a list, so batching entries into a single call would lose the
// ability to say *which* entry a FAIL belongs to. A FAIL's Finding is
// tagged with entry.ID via IssueCode (reusing the field ValidatePolicy
// puts its issue codes in) so it gets a stable, suppressible rule_id.
//
// The per-entry calls for a given document run concurrently (bounded by
// awsCallConcurrency) since nothing about the one-call-per-entry
// requirement above forces them to run one at a time.
func runDenyListChecks(ctx context.Context, c *awsval.Client, obj input.Object, entries []denylist.Entry) ([]render.Result, error) {
	if len(entries) == 0 {
		return nil, nil
	}

	docs := identityPolicyDocuments(obj)

	var all []render.Result
	for _, ld := range docs {
		if ld.doc == nil {
			continue
		}
		raw, err := json.Marshal(ld.doc)
		if err != nil {
			return nil, err
		}

		var mu sync.Mutex
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(awsCallConcurrency)
		for _, entry := range entries {
			g.Go(func() error {
				access := []types.Access{{Actions: entry.Actions, Resources: entry.Resources}}
				findings, err := c.CheckAccessNotGranted(gctx, string(raw), access, types.AccessCheckPolicyTypeIdentityPolicy)
				if err != nil {
					return fmt.Errorf("deny-list entry %q: %w", entry.ID, err)
				}
				for i := range findings {
					findings[i].IssueCode = entry.ID
				}
				results := render.FromAccessAnalyzer(obj.SourceFile, obj.Name, ld.loc, findings)
				mu.Lock()
				all = append(all, results...)
				mu.Unlock()
				return nil
			})
		}
		if err := g.Wait(); err != nil {
			return nil, err
		}
	}
	return all, nil
}

func mustBuiltins() []rules.Source {
	sources, err := rules.BuiltinSources()
	if err != nil {
		// The embedded bundle failing to load is a build defect, not a
		// runtime condition callers can act on.
		panic(fmt.Sprintf("iamsentry: embedded builtin rule bundle is broken: %v", err))
	}
	return sources
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `iamsentry — scan IAM policies against AWS Access Analyzer and local Rego rules

Usage:
  iamsentry scan [flags] <file-or-directory>
  iamsentry version

Flags:
  -no-aws            disable the AWS Access Analyzer layer (local Rego checks only)
  -rules-dir dir     directory of additional user-supplied .rego rules
  -fail-on level     minimum severity that causes a non-zero exit, or "never" to always exit 0 (default LOW)
  -no-color          disable ANSI color in output
  -o, -output fmt[=file]  output format[=file]: text (default), sarif, or github (Actions
                      annotations); repeatable, at most one without a file (goes to stdout)
  -suppressions path path to a suppressions YAML file (default: .iamsentry-suppressions.yaml if present)
  -ignore ids        comma-separated rule_ids to ignore for this run (unscoped, unreasoned, not for committing)
  -deny-list path    path to a CheckAccessNotGranted deny-list YAML file (no default; off unless given)
  -deny-list-dir dir directory of deny-list YAML files, merged (mutually exclusive with -deny-list)`)
}

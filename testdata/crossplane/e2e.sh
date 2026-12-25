#!/usr/bin/env bash
# Re-renders Upbound's platform-ref-aws IAM compositions with `crossplane render`
# (in Docker, no local CLI needed), checks the output still matches the committed
# *-rendered.yaml fixtures, and scans them with iamsentry (-no-aws).
#
# Needs Docker. UPDATE=1 rewrites the fixtures instead of diffing.
# Run from the repo root via `make crossplane-e2e`.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
bin="${IAMSENTRY:-$here/../../bin/iamsentry}"
cli=iamsentry-crossplane-cli:v2.5.0
yq=mikefarah/yq:4.55.1

# Pinned to what platform-ref-aws depends on; bump together with functions-*.yaml.
eks_tag=v2.4.0
lb_tag=v2.0.2
pi_tag=v2.0.1

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

docker build -q -t "$cli" "$here" >/dev/null

clone() { git -c advice.detachedHead=false clone -q --depth 1 --branch "$2" "https://github.com/upbound/$1.git" "$work/$1" 2>/dev/null; }
clone configuration-aws-eks "$eks_tag"
clone configuration-aws-lb-controller "$lb_tag"
clone configuration-aws-eks-pod-identity "$pi_tag"
cp "$here"/functions-*.yaml "$work/"

# render starts each function as a sibling container and dials it on localhost.
render() { docker run --rm --network host -v /var/run/docker.sock:/var/run/docker.sock -v "$work":/work -w /work "$cli" render "$@"; }

render configuration-aws-eks/examples/eks/eks-xr.yaml \
	configuration-aws-eks/apis/eks/composition.yaml functions-eks.yaml >"$work/eks-rendered.yaml"

# The LB controller policy lands in a nested PodIdentity XR, which needs a second render.
lb=configuration-aws-lb-controller/apis/awslbcontrollers
render --xrd "$lb/definition.yaml" configuration-aws-lb-controller/examples/awslbcontroller/example.yaml \
	"$lb/composition.yaml" functions-lb-controller.yaml >"$work/lb-controller-rendered.yaml"
docker run --rm -v "$work":/w -w /w "$yq" 'select(.kind == "PodIdentity")' lb-controller-rendered.yaml >"$work/podidentity-xr.yaml"

pi=configuration-aws-eks-pod-identity/apis/podidentities
render --xrd "$pi/definition.yaml" podidentity-xr.yaml \
	"$pi/composition.yaml" functions-pod-identity.yaml >"$work/pod-identity-rendered.yaml"

status=0
for f in eks-rendered.yaml lb-controller-rendered.yaml pod-identity-rendered.yaml; do
	if [[ "${UPDATE:-}" == 1 ]]; then
		cp "$work/$f" "$here/$f"
	elif ! diff -u "$here/$f" "$work/$f"; then
		echo "FAIL: $f drifted from a fresh render (rerun with UPDATE=1 if expected)" >&2
		status=1
	fi
done

# -fail-on never: this only checks the scan succeeds; parsing is asserted in Go tests.
"$bin" scan -no-aws -no-color -fail-on never "$here"
exit "$status"

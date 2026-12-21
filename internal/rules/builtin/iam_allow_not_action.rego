# Flags Allow + NotAction on Resource "*". NotAction grants everything
# except the listed actions, including any action AWS adds later, so on a
# wildcard resource it is close to full admin even though no statement
# says Action "*".
#
# Source: AWS IAM documentation on NotAction ("Allow with NotAction and
# Resource '*' ... grants access to all actions in all AWS services except
# the one specified").
package iamsentry.rules

deny[v] {
	stmt := iamsentry_permission_statements[_]
	stmt.Effect == "Allow"
	count(stmt.NotAction) > 0
	resources := {r | r := stmt.Resource[_]}
	resources["*"]
	v := {
		"rule_id": "iamsentry.iam.allow_not_action_wildcard_resource",
		"msg": sprintf("statement %q uses Allow with NotAction on Resource \"*\" — it grants every action except %v, including actions AWS adds later; list the allowed actions explicitly instead", [object.get(stmt, "Sid", "<no Sid>"), stmt.NotAction]),
		"severity": "high",
	}
}

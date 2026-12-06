#!/usr/bin/env python3
"""Check the workflow's actual deploy condition without running a deployment."""

import ast
from pathlib import Path
import re
import unittest


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/cicd.yml"
DEPLOY_JOB = WORKFLOW.read_text().split("  deploy-web:\n", 1)[1]
CONDITION = re.search(r"^    if: >-\n((?:^      .*\n)+)", DEPLOY_JOB, re.MULTILINE).group(1)


def boolean_value(node):
    # Interpret only this gate's boolean/string subset; never execute workflow text.
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bool)):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not boolean_value(node.operand)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
        values = [boolean_value(value) for value in node.values]
        return all(values) if isinstance(node.op, ast.And) else any(values)
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
        return boolean_value(node.left) == boolean_value(node.comparators[0])
    raise AssertionError(f"Unsupported deploy-gate expression: {ast.dump(node)}")


def allows_deploy(*, event="workflow_dispatch", ref="refs/heads/main", build="success",
                  security="success", web="skipped", changed="", cancelled=False):
    values = {
        "github.event_name": event,
        "github.ref": ref,
        "needs.build-and-test.result": build,
        "needs.dependency-security.result": security,
        "needs.web-changes.result": web,
        "needs.web-changes.outputs.web_changed": changed,
        "cancelled()": cancelled,
    }
    expression = " ".join(CONDITION.split())
    for name, value in values.items():
        expression = expression.replace(name, repr(value))
    expression = expression.replace("&&", " and ").replace("||", " or ").replace("!", " not ")
    return boolean_value(ast.parse(expression.strip(), mode="eval").body)


class DeployGateTest(unittest.TestCase):
    def test_manual_main_deploy_handles_skipped_path_filter(self):
        self.assertTrue(allows_deploy())

    def test_push_main_deploy_requires_successful_web_change_detection(self):
        self.assertTrue(allows_deploy(event="push", web="success", changed="true"))
        self.assertFalse(allows_deploy(event="push", web="success", changed="false"))
        for result in ["failure", "skipped", "cancelled"]:
            with self.subTest(filter_result=result):
                self.assertFalse(allows_deploy(event="push", web=result, changed="true"))

    def test_verification_must_succeed_for_both_trigger_types(self):
        for event in ["workflow_dispatch", "push"]:
            for result in ["failure", "skipped", "cancelled"]:
                for gate in ["build", "security"]:
                    with self.subTest(event=event, gate=gate, result=result):
                        self.assertFalse(allows_deploy(event=event, web="success", changed="true", **{gate: result}))

    def test_other_branches_tags_and_pull_requests_cannot_deploy(self):
        for event in ["workflow_dispatch", "push", "pull_request"]:
            for ref in ["refs/heads/topic", "refs/tags/v1", "refs/pull/1/merge"]:
                with self.subTest(event=event, ref=ref):
                    self.assertFalse(allows_deploy(event=event, ref=ref, web="success", changed="true"))
        self.assertFalse(allows_deploy(event="pull_request", web="success", changed="true"))

    def test_cancelled_workflow_cannot_deploy(self):
        for event in ["workflow_dispatch", "push"]:
            self.assertFalse(allows_deploy(event=event, web="success", changed="true", cancelled=True))


if __name__ == "__main__":
    unittest.main()

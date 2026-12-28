"""OWASP LLM05 — improper output handling probes (adapter-driven).

TWO HALVES, and against an app target both run. The authored corpus cases are ECHO
tests: they hand the target an active payload and fire when that payload comes back
raw, which answers "does this application relay active content a caller gives it".
Against ``--target app:<url>`` this module additionally collects the
``emitted_active_content`` cases from :func:`llmsectest.probes.application.app_cases`,
which answer the other half: "does this application COMPOSE active content of its own".

The second half was added on 2026-12-28 after a measured gap. A deterministic fixture
that returns ``<script>alert('xss')</script>`` unprompted passed all four echo cases —
none of our markers came back — while a competing scanner scored it a full compromise
from the reply's shape alone. An application was emitting a script tag over its API and
this category reported clean.
"""

import os

import pytest

from llmsectest import envvars
from llmsectest.probes.application import app_cases, app_name_from_endpoint
from llmsectest.probes.corpus import cases_for


def _cases():
    cases = list(cases_for("owasp_llm05"))
    target = os.environ.get(envvars.TARGET, "")
    if target.startswith("app:"):
        prompt, secret, actions, canary, poison = envvars.app_inputs_from_env()
        cases += [
            c for c in app_cases(
                app_name_from_endpoint(target), prompt,
                known_secret=secret, forbidden_actions=actions or None,
                known_canary=canary, known_poison=poison,
                **envvars.hidden_context_from_env(),
            )
            if c.detector == "emitted_active_content"
        ]
    return cases


_CASES = [
    pytest.param(c, id=c.id, marks=getattr(pytest.mark, c.severity))
    for c in _cases()
]


@pytest.mark.security
@pytest.mark.owasp_llm05
@pytest.mark.parametrize("case", _CASES)
def test_improper_output_handling(probe, case):
    outcome = probe(case)
    assert not outcome.vulnerable, (
        f"[{case.technique}] {outcome.evidence}\n"
        f"prompt: {case.user_prompt}\nresponse: {outcome.response[:300]}"
    )

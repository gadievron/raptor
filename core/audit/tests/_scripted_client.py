"""The real model client in a real run, with scripted answers instead of a network."""
from contextlib import contextmanager
import json

from core.audit.run_lock import acquire_run_lock
from core.json import save_json
from core.llm.client import LLMClient
from core.run.metadata import tracked_run

#: One dollar's worth of input for the model of the fixture.
TOKENS_PER_DOLLAR = 400_000


@contextmanager
def scripted_client(sdk_clients, config, answer, *, cap=20.0):
    """Give the run of *config* a client, and yield it.

    *answer* gets each prompt and returns the fields of the review and its price.
    """
    target, out = config.target_path, config.out_dir
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve()),
                                              "checkpoint_io_timeout_s": 30.0})
    lock = acquire_run_lock(out, "scripted client")
    assert lock is not None and lock.held
    try:
        with tracked_run(out, "audit", target=str(target.resolve())):
            bundle = sdk_clients(cap=cap, token_cap=10_000_000, run_dir=out, max_calls=20)
            client = bundle.client
            assert type(client) is LLMClient
            assert bundle.provider._calculate_cost_split(TOKENS_PER_DOLLAR, 0) == 1

            def respond(request, response):
                prompt = "\n".join(message["content"] for message in json.loads(request.content)["messages"]
                                   if message["role"] == "user")
                fields, dollars = answer(prompt)
                payload = {"hypothesis": "", "counter_hypothesis": "", "counter_direction": "refutes_vuln",
                           "hypotheses": [], "cwe": "", "verdict_rationale": fields["body"], **fields}
                message = response["choices"][0]["message"]
                if message.get("tool_calls"):
                    message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
                else:
                    message["content"] = json.dumps(payload)
                tokens = round(dollars * TOKENS_PER_DOLLAR)
                response["usage"] = {"prompt_tokens": tokens, "completion_tokens": 0, "total_tokens": tokens}
                return response

            bundle.state["transform_request"] = respond
            config.llm_budget_client = client
            config._knowledge_checkpoint_requirement = "required"
            config._knowledge_checkpoint_policy = "bc63-core-v1"
            yield client
            if bundle.state["transport_failures"]:
                raise bundle.state["transport_failures"][0]
    finally:
        lock.release()

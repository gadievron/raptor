# Experimental OpenAI Responses integration

Responses is an explicit model setting. Existing models continue to use Chat Completions; no model-name heuristic changes the selected API. This integration is a candidate for offline CI, not a declaration of live-provider compatibility or default adoption.

## Selecting the API

A normal model configuration can select the API and reasoning effort:

```json
{
  "provider": "openai",
  "model": "gpt-6-sol",
  "openai_api": "responses",
  "reasoning_effort": "high",
  "max_output": 16384
}
```

Use the existing credential configuration and dispatcher for the deployment. Keys are deliberately absent from this example. `openai_api` accepts `chat_completions` (the default) or `responses`. `reasoning_effort` is optional and must be supported by the actual model and deployment; validating its shape is not capability discovery. Exact pinned-model configuration retains its endpoint, limits, timeout and API settings. Output limits remain capped by the known model limit.

The same selection is available through `ModelConfig(openai_api="responses", reasoning_effort="high", ...)` and the existing provider factory. An `LLMClient` must use its normal prepared-admission lifecycle, including `enable_prepared_admission()` and a run-bound attempt store where the command requires one. Direct `generate`/`generate_structured` without an owned prepared attempt refuse.

`make_responses_client` uses the original client builder, authenticated caching and text/schema transcript recording or replay. It selects one explicit OpenAI primary and accepts enabled fallbacks only when each explicitly selects OpenAI Responses with a distinct model name. It never converts a Chat fallback implicitly. The constructor captures the ordered routing policy; subsequent policy mutation or unconfigured per-call routes refuse before cache lookup or provider creation. Same-name alternate-endpoint fallbacks remain unsupported. The caller owns provider/SDK cleanup, as with existing clients.

Each fallback uses the original prepared attempt admission and settlement. Unknown usage holds remain reserved, and another attempt must independently fit the remaining limits. A helper model refusal or content-filter response terminates that logical call after accounting and failure telemetry, without sending the input to another model. Budget, admission, phase-terminal authentication and interruption errors also propagate. Cache keys separate captured helper policies and per-call fallback exclusions; text cache replay retains the authenticated serving model and resolved snapshot with zero new cost.

Transcript replay retains the original offline normalization: no live provider, credentials, caches or fallback routing. Native tool turns and streams still lack an adopted transcript schema, so replay refuses and recording warns instead of claiming native replay support. A supplied protected public catalog retains its existing constructor restrictions; this helper does not grant OpenAI catalog authority.

## Compatibility boundaries

| Contract | Chat Completions | Explicit Responses |
| --- | --- | --- |
| Text and locally validated structured output | Existing client API | Same client/result API; native `text.format` schema |
| Provider and cache identity | Endpoint, credential, API and effort are separated | Same separation; no cross-API cache answer reuse |
| Reasoning effort | Explicit `reasoning_effort` on supported reasoning models | Native `reasoning.effort` |
| Sol/Luna structured output at default or non-none effort | Instructor native JSON Schema mode | Native Responses JSON Schema; no Instructor generation |
| Sol/Luna native tools at default or non-none effort | Refuses before dispatch | Native function calls through `ToolUseLoop` |
| Sol/Luna Chat native tools with effort `none` | Retained | Responses also supports explicit native turns |
| Native tools and streaming | Existing loop API | Same loop API with opaque continuation and validated final output |
| Dispatcher worker SDK route | Existing worker transport | Same stock SDK transport and request-admission hooks |

The exact Sol/Luna capability rule does not guess capabilities for arbitrary model aliases or gateways. Unknown models retain their existing server-validated behavior. The locked Instructor/OpenAI versions and offline wire tests are explicit compatibility dependencies.

Native `turn`/`turn_stream` use the existing `ToolUseLoop` budget, token, context and iteration contract. They do **not** claim LLMClient prepared-attempt admission for native tool turns. There is one SDK attempt per native turn; unsupported retry/options fail explicitly. The streaming loop stops its pre-content retry once an actual Responses event has arrived. Received usage is counted once, including reasoning tokens, before semantic validation can fail. A stream without final trustworthy usage raises with unknown usage; it is not represented as a successful free turn.

Known text-only native terminal output maps `max_output_tokens` to the loop's truncation stop and content filtering or a completed refusal to its refusal stop. These outcomes do not continue the tool loop. Unknown terminal reasons, missing usage and incomplete function calls remain errors; partial function arguments never dispatch a handler.

The worker-route test uses the real dispatcher SDK constructor with in-memory transport. It is not proof of live UDS peer authentication, credential custody, confined scanners or a hosted deployment. Child-token provider/path restrictions are unchanged; this integration does not grant children OpenAI access.

## Native continuation and tools

The provider sends `store=false`, `background=false`, and requests encrypted reasoning continuation. Function outputs are returned through the original loop, including its untrusted-output wrapper and handler controls. Native output items are carried opaquely in `Message.provider_continuation`, bound to the selected route and visible assistant content. Altered or foreign continuation refuses; encrypted data is not decrypted or printed in object representations. Prior reported reasoning contributes once to the loop’s coarse context estimate, independently of billing, which already counts it. This is not an exact next-request context bound. Chat Completions refuses opaque Responses history rather than silently dropping it.

Malformed function arguments are never dispatched as an invented empty object. Unregistered or duplicate calls, incomplete output and unavailable reasoning continuation fail rather than losing state or silently resending through Chat. Streaming deltas must agree with the final native response before the loop accepts that turn. Closing the generator closes the SDK transport stream.

## Privacy and unsupported features

Text/schema generation uses inline text, a positive `max_output_tokens`, `store=false`, and `background=false`. Structured output uses the installed SDK's strict-schema converter, then the existing Pydantic and unknown-field checks. The converter is a private SDK helper and therefore requires compatibility qualification when upgrading the SDK.

No background jobs, stored conversations, `previous_response_id`, remote input references, hosted tools, images or automatic endpoint migration are enabled. Unsupported options refuse instead of disappearing. No failure silently switches API surface; explicitly configured ordinary model fallback remains the original client's policy.

The offline tests use real installed SDK objects and HTTPX MockTransport/SSE bytes, never paid model calls. Focused offline passes do not substitute for full repository CI or live model/deployment qualification.

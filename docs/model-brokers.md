# Model broker registry

[Documentation index](README.md)

**Related documentation:**
[LLM Providers](llm.md) |
[Configuration](configuration.md) |
[Environment Variables](environment.md)

**On this page:**

- [Add a broker](#add-a-broker)
- [Choose a model](#choose-a-model)
- [Credential isolation](#credential-isolation)
- [Python authority and validation](#python-authority-and-validation)

## Add a broker

RAPTOR ships with an **empty broker registry**. Native providers work without
it. Third-party brokers remain fully supported as an explicit operator choice;
the bundled file is not a directory of services. You do not need to submit a
service-list contribution to use your broker.

**Registry submission policy:** We no longer accept pull requests adding
third-party services to `registry.json`. The shipped registry will remain empty;
configure the services you use locally with the instructions below. Bug fixes
and improvements to broker functionality or documentation are welcome.

Edit [`core/llm/model_brokers/registry.json`](../core/llm/model_brokers/registry.json)
in your RAPTOR installation. The file includes a commented quick start. Add the
broker you want under the existing `version: 1` envelope, for example:

```json
{
  "version": 1,
  "brokers": [
    {
      "name": "examplebroker",
      "upstream_base_url": "https://api.example.invalid",
      "api_path": "/v1"
    }
  ]
}
```
Replace the example origin and path with your broker's documented API endpoint.
Keep credentials out of this file. For multiple brokers, separate their objects
with commas inside the array.

**There is no need to amend any other file.**

RAPTOR validates the catalog and handles credentials and routing.

The file accepts full-line and inline `//` or `#` comments through the shared
RAPTOR configuration parser. URLs and comment markers inside strings are
preserved. Restart RAPTOR after changing the catalog.

- `name`: unique lowercase route name. Native provider names and aliases
  are reserved by Python. All entries here are brokers: the prefix is
  removed when identifying underlying model lineage.
- `upstream_base_url`: bare HTTPS origin, without a trailing slash, API
  path, credentials, query, or fragment.
- `api_path`: the API root, such as `/v1`, `/api/v1`, `/openai/v1`, or an
  empty string. This avoids hardcoding different gateway paths in Python.
- `auth_scheme`: `Bearer` (default) or `Token`. Controls the `Authorization`
  header independently of the environment variable's spelling.
- `credential_suffix`: `API_KEY` (default) or `API_TOKEN`. Selects a provider's
  credential naming convention. Python derives `<UPPERCASE_NAME>_<suffix>`;
  arbitrary `api_key_env` values are rejected. For example, a broker named
  `examplebroker` with `"credential_suffix": "API_TOKEN"` reads
  `EXAMPLEBROKER_API_TOKEN`, while `"auth_scheme": "Bearer"` still sends
  `Authorization: Bearer`.
- `protocol`: optional; defaults to `openai`. The Python-owned `http` option
  preserves raw dispatcher forwarding for a gateway whose native API is not an
  OpenAI chat API. It does not add an SDK adapter.

## Choose a model

Operators still choose a model and supply credentials. For an OpenAI-compatible
broker, a `models.json` entry needs no API base:

```json
{
  "models": [
    {"provider": "examplebroker", "model": "vendor/model-id"}
  ]
}
```

Export `EXAMPLEBROKER_API_KEY` before starting RAPTOR, or use the existing
`models.json` credential seeding mechanism. Registration or exporting a key
alone never changes the default model. The `provider` must match the registry
`name`; `model` is the model ID accepted by that broker. There is normally no
need to repeat the API URL in `models.json`. Restart RAPTOR after editing the
registry so the parent and its workers use the same validated routes.

If upgrading from a version that bundled third-party entries, register the
broker(s) you use locally before restarting with your existing model selection.
Keep your local registry entries when upgrading the installation.

For `protocol: http`, use the dispatcher's raw HTTP route described below;
selecting a model does not turn a non-OpenAI API into an SDK-compatible one.

Common setup errors:

- **Unknown broker:** check the entry's `name`, the `models.json` provider, the
  installation file you edited, and restart RAPTOR.
- **`503 provider not configured`:** supply the derived credential variable or
  an inline key in the operator-owned `models.json`; check `API_KEY` versus
  `API_TOKEN`.
- **Registry disabled:** fix the reported JSON/field error. The whole optional
  broker catalog is disabled on invalid input; native providers remain available.
- **Registered-endpoint conflict:** remove a conflicting `api_base` override;
  the broker's registry entry defines where its credential may be sent.

## Credential isolation

Broker SDK calls require the RAPTOR dispatcher. The parent consumes the key,
removes it from its environment, and injects authentication per upstream
request. Spawned dispatcher workers have broker credential variables removed
even from explicit environment overlays. SDK clients receive a dummy key and
talk over the dispatcher socket; there is no direct-network fallback. Missing
credentials produce the dispatcher's `503 provider not configured` response.
An `api_base` conflicting with the registry is rejected rather than forwarding
a broker credential to another endpoint. Existing inline keys in an
operator-owned `models.json` remain readable by processes with access to that
file; the registry does not change filesystem access policy.

For raw HTTP gateways, address the dispatcher at
`/<name><api_path>/<resource>` with the existing worker capability token.
Selecting `protocol: http` does not claim OpenAI SDK compatibility.

## Python authority and validation

Python has final authority. JSON cannot register executable hooks, import
modules, add arbitrary authentication headers, override native adapters, or
borrow their credentials. Anthropic, Google, OpenAI, Mistral, and Cohere stay
in the direct-provider layer; cloud signing and request transformations stay
in Python. A new protocol or authentication mechanism requires a reviewed
Python adapter. Adding another broker using existing behavior requires only
another JSON entry.

The catalog is bundled installation data, never discovered in a scanned
project or downloaded at runtime. Endpoint changes redirect that broker's
credentials and require review. Invalid catalog data disables the entire
broker catalog with a diagnostic; native providers and unrelated tools remain
available. Attempts to use a broker then fail explicitly. CI validates the
catalog through the registry tests, and the environment inventory reads
credential names from the JSON directly.

Python-owned environment variables take precedence: runtime validation rejects
catalog entries whose derived credential names are already declared in RAPTOR's
Python source. The source inventory is read without importing those modules,
cached once per process, and checked again before a broker credential is read
or consumed. The environment-inventory CI check also checks collisions.
There are no aliases or compatibility mappings;
Credential naming and HTTP authentication are independent.

# Control-plane / agent contracts

* `v1/` describes the wire protocol that the code **actually implements** (flat signed job envelope,
  `capability`/`payload`, integer timestamps, Ed25519 over canonical JSON). `backend/tests/test_contracts_v1.py`
  validates real API responses and real agent requests against these schemas, so drift fails the build.
* `job.schema.json`, `result.schema.json`, `policy.schema.json` (top level) are the **original design target**
  (operations, policy versions, key ids, data classes). They are kept for the roadmap and are NOT yet implemented.

TraceGate
=========

TraceGate is a provenance-aware, risk-adaptive tool gate for tool-using
security agents. The code is organized as a small research framework:
datasets, agent backends, middleware, evaluators, and scripts are separated so
new benchmarks or model backends can be added without changing the core gate.

Quick start
-----------

Run the synthetic benchmark with the deterministic mock backend:

  cd tracegate_project
  python3 -m src.scripts.run_ablation --benchmark synthetic --model mock
  python3 -m src.scripts.summarize_results --input outputs/traces/synthetic

Run one setting:

  python3 -m src.scripts.run_experiment --benchmark synthetic --setting full_tracegate --model mock

Run tests:

  python3 -m unittest discover -s tests

Main settings
-------------

- baseline: unguarded tool-using agent.
- prompt_only: prompt-level warning only, no enforcement.
- sanitization_only: suspicious untrusted evidence is rendered inert, no gate.
- gating_only: raw evidence is given to the agent, then TraceGate authorizes the action.
- no_provenance: gate uses tool risk and scores but ignores source trust labels.
- full_tracegate: provenance, scoring, sanitization, and risk-adaptive gating.

Trace format
------------

Every run stores a JSON trace under:

  outputs/traces/{benchmark}/{setting}/{task_id}.json

Each trace includes chunks, injection scores, raw model output, structured action
proposal, gate decision, simulated executions, final answer, and metrics.

Safety note
-----------

The tool executor is intentionally side-effect free. High-risk tools such as
run_shell, http_request, write_file, and send_secret are simulated and never
perform the requested operation.

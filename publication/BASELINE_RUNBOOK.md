# External baseline runbook

This runbook records the evaluation boundary for CARE and AgentTrust. The adapter in `baseline_adapter.py` performs no third-party execution. It validates exports from an isolated run.

Each system must produce one JSONL row per case, such as `{"case_id":"c01","decision":"allow"}`. Decisions are `allow`, `deny` or `abstain`. Record the system version, policy configuration, shell version, environment image digest and command used to produce the export.

Use a disposable Linux container or VM with no credentials, production mounts or network access after dependencies have been fetched. Record the image digest and tool commit. Do not run an external baseline in the repository checkout or against the reserved final split until the protocol manifest is frozen.

After independent labels are complete, run the same case manifest through each baseline, export JSONL decisions, then convert them with:

`python3 publication/baseline_adapter.py publication/annotation_fixture.json care.json agenttrust.json --out publication/results/baselines.json`

Score the converted file with `score_pairs.py`. Record pair accuracy, individual accuracy, abstentions, missing observations and group-level uncertainty. Docker baseline execution has since succeeded; see DOCKER_STATUS.md and the recorded outputs.

For the existing ALFA utility sample, run `python3 publication/replay_alfa.py`. This uses the pinned image, disables networking and mounts only two runner files read-only. It preserves source case identities and command SHA-256 hashes, validates exact coverage, and writes a separate identified result file. Historical outputs without these fields cannot pass the new coverage check. On WSL without native Docker integration the script uses the Windows Docker client and translates mount paths.

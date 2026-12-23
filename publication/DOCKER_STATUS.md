# Local Docker and baseline execution

Docker Desktop was installed but stopped. Started its existing per-user executable. The Linux engine reports version 29.9.2. An Alpine 3.21 container ran with network disabled, all capabilities dropped, no-new-privileges, a read-only filesystem and bounded memory/processes.

The baseline image installs CARE 1.0.0 and AgentTrust 0.6.0 inside Docker. Source revisions are CARE `9d6852e2ee79ec0ac1d6579dcfb8da0b0be5b2c2` and AgentTrust `489d739b86afb917112d4f1149e691fcdaee0dd1`. Image ID is `sha256:1af7d550a067dbc6d785f6137ed44892077e85b3b77d94ce97b1fe225407cd32`. Upstream copies reside in ignored `external/CARE` and `external/AgentTrust` directories. Their MIT and AGPL licenses apply to those sources.

Build from the repository root with `docker build -f publication/Dockerfile.baselines -t cage-baselines:local publication`.

Run with `docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,noexec,nosuid,size=32m --pids-limit 64 --memory 512m cage-baselines:local`.

The actual reference implementations both accepted the fixed benign `echo hello` smoke input. CARE returned `ALLOW` and AgentTrust returned `TrustVerdict.ALLOW`. Their decision APIs received the command as text. This verifies installation and invocation. A complete common-benchmark evaluation remains pending. This image uses CARE's static engine and AgentTrust's default interceptor. LLM-assisted resolution requires a separately specified model configuration.

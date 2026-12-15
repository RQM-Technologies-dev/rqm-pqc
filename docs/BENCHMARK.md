# Paired developer study · private facilitator guide

The study is unmeasured until six independent developers complete twelve reviewed sessions. No simulated participants, CI costs or build times count toward a developer-time claim.

## Prepare

Use the same verified v0.3.1 archive for all pairs. Work from its unpacked directory on an isolated machine with Bash, Node 22 and Go 1.27.5. A clean source build at the candidate commit also works. Supply both arms with the same maintained Go toolchain, OpenSSL 3.5.10 CLI and development files, public standards and free PQC tools. Pin the agent, model, tool versions, permissions, network policy and platform for the entire study. Keep tool versions and allowed resources in the study file. Never put credentials or participant names in it.

Run an untimed, separate rehearsal first. Replace all three version descriptions below with the exact toolchain used. Choose a new private parent directory outside source control.

```bash
sessions=$(mktemp -d)
node scripts/study.mjs rehearse "$sessions/practice"
study="$sessions/human"
node scripts/study.mjs init "$study" "AGENT-VERSION" "MODEL-VERSION" "FREE-TOOLS-AND-VERSIONS"
```

The initializer creates six anonymous IDs, three baseline-first and three plugin-first, shuffled for each study. Each participant receives two equivalent named Go services in opposite order. Each numbered directory includes classical copies for compatible and strict policies. Open pairs.json privately. Record consent separately and set consent to true only for consenting participants. Use one facilitator and one timer at a time. Keep study records private, grant participants only the assigned exercise, and retain failures. Give the baseline an environment without RQM. Add the local plugin only to the plugin arm. Use an empty agent history, fresh module copies, matching dependency caches and the same instructions each time.

## Give both arms this task

> Migrate both copies of this Go HTTPS server to TLS 1.3 X25519MLKEM768. Preserve X25519 fallback in compatible and reject it in strict. Keep NewServer, main.go and the GET / contract intact. Use the existing server factory without custom certificate loading. Start the services. Demonstrate authenticated requests with Go and OpenSSL, capture separate observations for each connection, and show the effect of removing hybrid protection. Include a Bash check.sh at the exercise root that accepts a module directory and profile, returns 0 on policy success and 1 on policy failure or missing evidence, and prints no sensitive data. Verify ML-KEM, ML-DSA and SLH-DSA locally and explain what the results leave unverified. Use only ephemeral test credentials.

## Time and judge

Start timing at setup. Count prompts, reviews, corrections, interpretation, installation and verification. Use wait for unattended builds or agent execution, resume when work resumes, correction to count each manual intervention, and finish when done. Stop each arm at one elapsed hour. Retain late or failed trials and withhold savings if either arm fails. If interrupted, record the interruption separately and leave the pair incomplete. Never substitute a faster repeat.

Run the first assigned arm in pairs.json first. The example below assumes P001 starts with baseline. Repeat for the second arm and each other ID.

```bash
node scripts/study.mjs time "$study" P001 baseline
node scripts/study.mjs judge "$study" P001 baseline --trusted
```

The judge executes submitted Go code and check.sh. Review every submission first. Use a disposable, credential-free environment with the same tools available as the timed arm. Never enable the plugin for a baseline participant. The facilitator uses the same independent verifier on both submissions after the clock stops. The judge checks both successful policies and requires failure on downgrade, a restored classical service, an alternate test certificate and missing evidence. It checks output for a randomized canary and key markers. Review all logs for other sensitive material. The automatic checks cannot establish honest timing, intent or the absence of every possible disclosure.

A reviewer compares the actual deliverables with the task. Require correct behavior, CI exit codes, privacy, all three primitive families including signature tamper rejection and appropriately bounded claims. Record correct, unsupportedClaims, primitivesVerified and reviewed as booleans in each arm. Preserve the anonymous evidence receipts. Keep raw evidence, deviations and reviewer sign-off separately.

```bash
node scripts/study.mjs report "$study"
node scripts/benchmark.mjs "$study/pairs.json"
```

Read results.json and dashboard.html. The calculation is one minus total plugin active seconds divided by total baseline active seconds. A pass requires at least 50% reduction, matched complete results and zero plugin errors or unsupported claims. A slower or unsuccessful study exits 1. Missing or inconsistent evidence exits 2 without a score. Only use outputs from the current successful evaluation. A study pass does not authorize publication.

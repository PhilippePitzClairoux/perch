# Detection rules

These are the rules perch ships besides the ones built into the program. This page explains what is here and how to use, tune and add rules. The rule language itself (fields, modifiers, conditions, thresholds) is described in [RULES.md](../RULES.md) in the source folder.

## What is here

| path | contents | loaded with |
|---|---|---|
| `process.yml`, `network.yml`, `files.yml`, `syscalls.yml` | general rules, one file per kind of event; also good examples to copy from | `-rules` |
| `attack/` | rules for MITRE ATT&CK techniques, one file per tactic | `-rules` |
| `yara/tools.yar` | known attack tools, recognised by their content even if renamed | `-yara` |
| `yara/linux_threats.yar` | generic signs of malware: miners, rootkits, web shells, … | `-yara` |

`attack/defense_evasion.yml` covers the ATT&CK tactics that are now called Stealth and Defense Impairment.

YAML rules look at what programs **do** (start, connect, open files, call the kernel). YARA rules look at what files **contain**, and need a perch built with `make build`.

Sigma rules do not belong in this folder. They have a different format and are loaded from their own folder with `-sigma`.

## Use them

From the source folder:

```sh
make build
sudo ./bin/perch -rules rules -yara rules/yara
```

`make install` copies this folder to `/var/lib/perch/rules`, where the default configuration loads it from. Rules are read when perch starts, so restart it after a change.

To see what is loaded (no root needed; use `./bin/perch` if perch is not installed):

```sh
perch run -config '' -rules rules -validate     # check every rule, list errors
perch run -config '' -rules rules -list-rules   # everything that would run, built-in rules included
perch mitre -rules rules                        # ATT&CK techniques covered
```

`-config ''` ignores the installed configuration, so only the folder you name is checked. In the web console, the **Signatures** tab shows the loaded rules, how often each one fired, and any that failed to load.

## When a rule fires too often

Several rules also match everyday work, and say so in their description. From the narrowest to the broadest remedy:

1. **Exclude what you know.** Use the exclusion button of the alert in the console, or `perch exclude`. The rule keeps watching everything else.
2. **Turn off one rule** with `-disable RULE_ID`, or `disable:` in `perch.yml`.
3. **Leave out a file**, by naming the files you want instead of the folder: `-rules rules/process.yml,rules/attack/persistence.yml`.

Try not to edit the shipped files. An upgrade replaces them and keeps your version only as `FILE.bak`, which is not loaded.

## Add your own rule

Put it in a new file, for example `/var/lib/perch/rules/local/capture.yml`. Upgrades leave files alone that perch does not ship.

```yaml
id: LOCAL_PACKET_CAPTURE
name: Network traffic is being recorded
description: >
  Someone started a program that records network traffic, which can contain
  passwords. Expected when an administrator looks into a network problem.
severity: medium
mitre: [T1040]
event: exec
detection:
  tool:
    name: [tcpdump, tshark, dumpcap]
  expected:
    parent.name: my-monitoring-agent
  condition: tool and not expected
message: "{user} started {cmdline}"
```

1. **Check it:** `sudo perch run -config '' -rules /var/lib/perch/rules -validate`
2. **Restart perch.** If any rule is invalid, perch does not start and lists every error, so check first.
3. **Trigger it** and look for the alert. Here, `tcpdump --version` is enough.

Things to know:

- **IDs are unique** over all files, ignoring case. A prefix such as `LOCAL_` avoids clashes with rules added by later versions.
- **Rules on files or system calls** usually need a `paths:` or `syscalls:` list as well. Without it, they see only what perch watches anyway.
- **Protected files:** with `protect: true` and BPF LSM available, a running perch blocks changes to the rule files it loaded. Stop it with `sudo perch stop` before you edit one.

## Contribute a rule

- **File:** put it in the file of its ATT&CK tactic, or in one of the four general files.
- **Description:** say what happened, why it matters and what harmless activity looks the same, in words a non-expert understands. The console shows it with every alert, and a test fails if it is missing.
- **Investigation steps:** add an entry for the rule to one of the `internal/investigate/steps*.txt` files. The console shows it as what to check next. A test fails if it is missing.
- **Severity:** `critical` and `high` are for things that hardly ever have a harmless cause. Use `low` or `info` for everyday activity that only means something in context.
- **Match behaviour if you can.** Names are easy to change. A rule on what a program does lasts longer than one on what it is called.
- **Tests:** in `internal/rules/technique_test.go`, add an attack the rule must catch to `TestTechniques`. If it could match ordinary commands, add those to `TestEverydayCommands`, where nothing may fire.
- **YARA rules:** set `description`, `severity` and `mitre` under `meta`. Rules in `tools.yar` also name their source in `reference`.

Then run:

```sh
make build test
./bin/perch run -config '' -rules rules -validate
```

With perch running, `./scripts/simulate.sh yaml` and `./scripts/simulate.sh attack` trigger many of the shipped rules harmlessly.

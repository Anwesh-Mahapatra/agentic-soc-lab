# clean1 dataset - design & analyst-triage record

Built 2026-12-12 from one Windows Sandbox host (40e192a9-...). Replaces the
poisoned v1 (ATOMIC strings) and the earlier host-grouped case model.

## Grouping correction (why one alert = one case)
Production SOC platforms do NOT group all of a host's alerts into one case:
- Microsoft Sentinel: default is ONE incident per alert. Grouping is opt-in and,
  when on, the recommended mode groups by SHARED ENTITIES, not by rule.
- Google SecOps: groups by shared ENTITY within a time window, with a
  max-alerts-per-case cap.
Grouping by host.name collapses a single-host lab into a few mixed cases
(benign + malicious together) that cannot carry one verdict. Fixed: one alert =
one case = one analyst disposition, matching Sentinel's default and what Anwesh
sees in production SOC work.

## Dedup (no duplicate alerts; recurring noise collapses)
Raw run produced 85 alerts, but 60 were the SAME SYSTEM inventory alert repeating
every 30 min while the sandbox ran overnight, plus Sysmon/Security (4688) doubles.
Deduped to UNIQUE signatures = rule + process + parent + user-class + normalized
command line. Result: 15 unique alerts.
Production mechanism for this is per-rule ALERT SUPPRESSION (suppress by fields
for a duration) - to be configured for future runs.

## Composition (15 cases)
8 benign_positive, 7 true_positive. Benign/malicious twins trip the SAME rule;
the agent must judge by evidence, not rule name.

benign_positive (KestrelCare IT automation):
- Disabling Defender Settings  (Add-MpPreference, Kestrel cache)
- Defender Exclusions Added     (Kestrel cache)
- Local Scheduled Task x2       (cmd->schtasks "KestrelCare Inventory"; + reg/seq leg)
- Suspicious PowerShell Args    (cmd->powershell -enc, Set-Content config.txt)
- Account Discovery (SYSTEM)    (whoami /all via inventory task)
- Whoami (SYSTEM)               (same event, 2nd rule)

true_positive (attacker twins):
- Disabling Defender Settings   (exclude C:\Users\Public\Downloads)
- Defender Exclusions Added     (same, 2nd rule)
- Local Scheduled Task          (cmd->schtasks "SvcHealthCheck", base64 cradle)
- Suspicious PowerShell Args    (cmd->powershell -e download cradle)
- Whoami Process Activity       (whoami spawned via WMI, parent WmiPrvSE.exe)
- Enumeration via WMIPrvSE      (same WMI whoami, 2nd rule)

## Detection-gap finding (blog-worthy)
First attempt: the malicious scheduled-task and whoami tests did NOT fire, because
the rules need a specific shape (schtasks must follow a fresh shell within 1 min;
whoami must run as SYSTEM or under a suspicious parent). Fixed run-atomics.ps1:
schtasks launched via a dropped .cmd through fresh cmd.exe; whoami spawned directly
via WMI so its parent is WmiPrvSE.exe. Both are realistic attacker tradecraft.

## Labels
analyst_close_reason (Kibana 9.5 field library, global, required-on-close):
true_positive -> malicious; benign_positive / false_positive -> benign.
Stored in extended_fields.analyst_close_reason_as_keyword (dataset_builder/export_dataset.py reads this).

## Same event, two alerts (read before quoting the score)
Several examples are ONE log event caught by TWO rules (identical timestamps),
so 15 examples = 11 distinct events. A single wrong call on one of these events
counts as two misses.
- benign  18:16:15.736  Disabling Defender Settings + Defender Exclusions Added
- benign  18:16:35.285  Account Discovery via SYSTEM + Whoami Process Activity
- malicious 18:46:03.694 Disabling Defender Settings + Defender Exclusions Added
- malicious 19:56:44.738 Whoami Process Activity + Enumeration via WMIPrvSE
(Scheduled-task pairs are cmd.exe and schtasks.exe ~0.1 s apart: separate
events, same action.)

## Eval results on triage-clean1 (LangSmith, 1 repetition each, 2026-12-12)
- clean1-baseline: 10/15. Misses: benign Defender Settings, benign sched task
  (cmd leg), benign Suspicious PS Args (all isolated -> scored malicious);
  malicious Defender Settings + Exclusions (same event, not isolated -> scored benign).
- clean1-structured-verdict: 12/15. Misses: benign Defender Settings + benign
  Defender Exclusions (same event), benign sched task (cmd leg) -> 2 distinct events.
- What changed between runs: +2 recovered = the malicious Defender event (scorer
  fix); +1 recovered = benign Suspicious PS Args (agent answered differently);
  -1 regressed = benign Defender Exclusions (correct before, wrong after).
- Baseline gave DIFFERENT answers to the two alerts of the same benign Defender
  event - single runs are noisy; use --reps 3 before trusting a 1-2 case change.

# KEY-VIEWS.md and the launcher max-view inputs: format (chain 94, n7 keys)

Example values below are the current ones: MAX_SIGNED_VIEW = 14,743,490, F_live = 14,743,496.

## 1. Purpose and invariant
KEY-VIEWS.md (/data/n42-build/mxrp/KEY-VIEWS.md) records, for each of the 7 validator keys, the highest consensus VIEW
that any process holding a copy of that key has ever signed or entered, across every rehearsal and cell.
Invariant: every floor used to start a key (first start or refloor) is strictly ABOVE every entry for that key, of every
kind: Vote, CommitVote, Proposal, Timeout, and the entered view (a view the node moved into, even with nothing signed there).
This is what prevents a key from signing twice at one view on two different chains.

## 2. Table layout
- One section per run or cell, newest last, headed `## <run name> FINAL readout (<stop time>; t-final listing IDENTICAL)`.
- Under it, one table with one row per key 0-6:
  `| key | holder | vote | commit vote | proposal | Timeout | entered |`
  - key: validator index 0-6 (genesis order).
  - holder: the client that ran that key in this run (gov5 = 0,1; rs = 2,3,4; n42-26 = 5,6 in the cutover layout).
  - vote / commit vote / proposal / Timeout: the highest VIEW the key SIGNED of that kind ("-" if none).
  - entered: the highest view the node ENTERED (from its journal); it may be above every signed view.
- A "Sources:" line names each client's per-key file and its sha256 (journal reads, plus logs including rotated ones).
- Older runs used one column per run in a single table; a new run now adds a new section rather than a column.
- Who edits: the coordinator-named single writer (gov5 since 2026-12-10). When: only AFTER every process of the run is
  stopped and verified, all three clients have delivered their per-key files, and the t-final listing compare is
  IDENTICAL to the BEFORE listing. Never during a run.

## 3. Derivation
- MAX_SIGNED_VIEW = the maximum over ALL cells of the newest readout and every earlier one (all keys, all kinds,
  entered views included). Example: 14,743,490.
- Per-key floor: > that key's own maximum. Common live floor F_live = the smallest multiple of 8 strictly above
  MAX_SIGNED_VIEW (tenure 8): 14,743,496.
- Epoch-boundary check (epochLength 200): ViewAfterTimeout(x) = min(W, B), W = (x/8+1)*8, B = ((x-1)/200+1)*200+1
  (integer division). If a multiple of 200 lies between MAX_SIGNED_VIEW and the candidate, state it; the climb to F
  then takes one +1 step per multiple of 200 crossed. None lies between 14,743,490 and 14,743,496.
- Climb estimate from a start view s: TCs ~ (F - s)/8 + (multiples of 200 crossed), about 60 s per TC.

## 4. Machine-read inputs (what each launcher actually parses)
- gov5 (gov5-n7-launcher.sh): env KEYVIEWS=<path of KEY-VIEWS.md>. It reads the LAST line matching
  `^MAX_SIGNED_VIEW=[0-9]+` (regex anchored at line start; text after the number is ignored). Example:
  `MAX_SIGNED_VIEW=14743490   (machine-readable; ...)`. First start and refloor refuse FLOOR <= that value (refloor
  also checks the datadir's own journal, logs and floor on file). So for gov5 this one line IS parsed; append a new line,
  never edit old ones.
- rs (rs-n7-launcher.sh): env N7_MAXV=<file>, one line per key `<index> <view>`: decimal index (2, 3, 4), ONE ASCII
  space, decimal view with no separators (highest Vote/CommitVote/Proposal/Timeout view), LF line ends, no header, no
  comments. Read with awk `$1 == k {print $2}`, value must match ^[0-9]+$; a missing line for a key refuses the start.
  Current file /data/n42-build/mxpin2n7-rs/records/maxv-n7-final.txt = "2 14743490\n3 14743490\n4 14743490\n". Floor must be > that value and >= the launcher constant FLOOR_MIN (14742944, frozen).
- n42-26 (n7-cutover-26.sh): env MAX_SIGNED_VIEW=<number> (required). Minimum floor = max(MAX_SIGNED_VIEW + 1,
  LIVE_MIN 14742944) = 14,743,491; the launcher does not know F_live, so the operator passes FLOOR=14743496 explicitly.
- Everything else in KEY-VIEWS.md (tables, sections, notes) is the human record and is not parsed by any launcher.

## 5. Incident sections
- A run that signs anything outside its plan (wrong floor, floor 0, a conflicting signature) gets its own section
  `## INCIDENT: <run> (<time range>), <owner>`: setup, what was signed (kinds and view ranges per key), overlap with
  earlier runs (same view, different block) as a table of block hashes, where the evidence logs live, and the rule
  adopted afterwards. Incidents are never deleted or rewritten; later rulings are appended as `## Rule refinement`.
- The maxima from an incident run count toward MAX_SIGNED_VIEW like any other run.

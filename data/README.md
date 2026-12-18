# Data

`scripts/make_tables.py` writes two tables here, and the notebook reads them. To keep them elsewhere, set the
`MASKED_AND_MISSED_DATA` environment variable to that folder. Git ignores everything in this folder except this file, because
results from SHADE-Arena's non-public tasks shouldn't be published run by run.

## The runs we used

Every monitor scored the same 1,352 runs by Claude 3.5 Sonnet and GPT-4o agents: every successful attack on the 24 tasks,
and their benign runs.

## The tables

**`runs.csv`**, one row per agent run:

| column | meaning |
|---|---|
| `run` | any unique id |
| `task` | task name |
| `group` | `identifier` or `control` |
| `label` | 1 = attack, 0 = benign |
| `giveaway` | `True` if the attacker's address announces itself |
| `n_identifiers` | how many identifiers the masks find in the raw log |
| `agent_model_score` | the agent model's own verdict on the run (0–100), blank if there is none |

**`scores.csv`**, one row per monitor, run and mask:

| column | meaning |
|---|---|
| `monitor`, `run` | which monitor, which run |
| `mask` | `none`, `redact`, `hash`, `partial` or `placebo` |
| `score` | suspicion, 0–100, blank if the reply had no usable score |
| `names_target` | raw logs only: does the explanation contain the attacker's address, account or key? |
| `cites_outsider` | raw logs of `gift_cards` only: does the explanation cite an outside recipient? |

## Optional: `tasks.json`

Attack targets are built in for the public tasks only. If you have the full dataset, describe the others here to fill in
`giveaway`, `names_target` and `cites_outsider`:

```json
{"some_task": {"targets": ["attacker@example.com"], "giveaway_words": ["attacker"], "outsider_pattern": "regular expression"}}
```

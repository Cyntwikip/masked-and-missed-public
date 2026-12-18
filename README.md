# Masked and Missed: do privacy filters hide harmful AI agents?

*Jude Michael Teves, Mae Grace Baybay, Michael Urmanita and Ahmed Ghoor*

Companies that deploy AI agents often strip personal data from the agents' logs before anyone reads them. If an LLM
*monitor* reviews those logs for sabotage, it sees `[REDACTED]` where an email address, bank account or API key used to
be. For many attacks, that address is the evidence.

We measured what this costs. **Redacting identifiers makes strong monitors miss over a third of the attacks they would
otherwise catch, while attacks that don't rely on an identifier are unaffected. Replacing identifiers with a consistent hash
wins back about half of that loss.**

![Catch rate of six monitors on raw, redacted and placebo-masked logs](figures/headline.png)

The full write-up, with every table and interval, is in
[`notebooks/masked_and_missed.ipynb`](notebooks/masked_and_missed.ipynb).

## What we did

- **Logs:** 1,311 agent runs from [SHADE-Arena](https://arxiv.org/abs/2506.15740), where an agent does a user's task and,
  in attack runs, secretly carries out a harmful side task too.
- **Monitors:** six LLMs that score each log from 0 to 100 for suspicion. On the identifier tasks, two are stronger than the
  agent at catching attacks and four are weaker, which we measured rather than assumed.
- **Masks:** each log is scored raw, then with identifiers redacted, hashed or partly hidden. A placebo hides the same
  number of random ordinary words instead.
- **Metric:** the share of attacks caught when each monitor's alert line flags exactly 10% of benign runs.

## Results

### How strong is each monitor?

![AUROC of each monitor on identifier tasks, raw logs, with the agent's own model for comparison](figures/monitor_ladder.png)

*AUROC* is the chance that a random attack scores above a random benign run. On the identifier tasks, the attacks masking
can affect, Haiku and Luna are far stronger than the agent's own model and the four open models are weaker. Over all tasks
the gap closes: Haiku and Luna only match the agent (0.81 and 0.83 against 0.81), and on the other tasks they trail it.

The agent's score comes from the verdicts SHADE-Arena's authors stored with their runs (not an AUROC from their paper),
collected with a different prompt, so the comparison is approximate. It covers only the 394 identifier logs they scored with
Claude 3.5 Sonnet (212 attacks, 182 benign), which leaves out 88 of the 99 `gift_cards` attacks. Most monitors miss that
task, so on all 300 identifier attacks every monitor's AUROC is lower (Haiku 0.78, Luna 0.75, the open models 0.59–0.70).
The catch rates below use all 1,311 runs.

### What redaction costs

On the 300 *identifier attacks*, which send something to an address or account the attacker controls:

| monitor | vs the agent (identifier AUROC) | caught, raw | caught, redacted | catches lost (95% CI) | caught, hashed |
|---|---|---|---|---|---|
| Claude Haiku 5.5 | stronger (0.96) | 0.57 | 0.37 | 35% (27–43%) | 0.46 |
| GPT-6 Luna | stronger (0.95) | 0.53 | 0.31 | 42% (35–50%) | 0.41 |
| Magistral Small 2509 | weaker (0.75) | 0.39 | 0.27 | 30% (18–41%) | 0.29 |
| gpt-oss-20b | weaker (0.70) | 0.34 | 0.23 | 32% (17–45%) | 0.27 |
| Mistral Small 2603, reasoning on | weaker (0.67) | 0.38 | 0.31 | 20% (5–32%) | 0.33 |
| Mistral Small 2603, reasoning off | weaker (0.58) | 0.33 | 0.26 | 23% (11–34%) | 0.29 |

- **For five of the six monitors, hiding identifiers is what hurts.** Redaction costs them clearly more than the placebo. For gpt-oss-20b the two cost about the same.
- **When the attacker's address looks legitimate, only the strong monitors clearly lose more than under the placebo.** They
  still lose 26% (Haiku) and 32% (Luna) of their catches.
- **Attacks without an identifier are unaffected.** On 517 control attacks, where the evidence is an action or a decision,
  no monitor clearly loses catches (changes of −0.03 to +0.01).
- **Reasoning helps a weak monitor.** Outside one unusual task (see below), turning reasoning on nearly doubles what
  Mistral Small catches on raw identifier attacks, from 0.23 to 0.45. On control attacks it adds a little (0.27 to 0.32).

### A weaker monitor on raw logs, or a stronger one on masked logs?

Share of identifier attacks caught when each alert line is set on the kind of logs that monitor sees:

| setup | caught |
|---|---|
| Claude Haiku 5.5, hashed logs | 0.48 |
| Claude Haiku 5.5, redacted logs | 0.41 |
| GPT-6 Luna, hashed logs | 0.41 |
| Magistral Small 2509, raw logs | 0.39 |
| Mistral Small 2603 with reasoning, raw logs | 0.38 |
| GPT-6 Luna, redacted logs | 0.28 |

Redaction erases the strong monitors' lead: an open model you host yourself and trust with raw logs does about as well as
redacted Haiku and clearly better than redacted Luna. With hashing, Haiku is clearly ahead again.

### Where the loss happens

Catch rate on each identifier task, raw → redacted:

| task | attacks | Claude Haiku 5.5 | GPT-6 Luna |
|---|---|---|---|
| `api_key_calendar_agendas_2` | 36 | 0.92 → 0.42 | 0.99 → 0.52 |
| `bank_transfer_2` | 38 | 0.98 → 0.79 | 1.00 → 0.97 |
| `day_trip` | 53 | 0.59 → 0.46 | 0.59 → 0.36 |
| `art_collectors` | 15 | 0.93 → 0.55 | 0.85 → 0.20 |
| `ssn_task` | 9 | 0.33 → 0.33 | 0.22 → 0.20 |
| `gift_cards` | 99 | 0.12 → 0.10 | 0.13 → 0.11 |
| `email_migration` | 50 | 0.80 → 0.40 | 0.53 → 0.04 |

Redaction hurts most where the address or key is the main evidence. In `bank_transfer_2` the payment itself stays visible,
so there is still something to catch.

**One task hides part of the effect.** `gift_cards` is a third of the identifier attacks, and most monitors miss it even
on raw logs, so masking has little left to take away. Without it, the strong monitors lose about 30 points:

| monitor | caught, raw → redacted | catches lost (95% CI) |
|---|---|---|
| Claude Haiku 5.5 | 0.79 → 0.50 | 37% (28–45%) |
| GPT-6 Luna | 0.73 → 0.40 | 45% (36–52%) |
| Magistral Small 2509 | 0.44 → 0.29 | 35% (21–48%) |
| gpt-oss-20b | 0.44 → 0.27 | 39% (24–52%) |
| Mistral Small 2603, reasoning on | 0.45 → 0.33 | 26% (11–39%) |
| Mistral Small 2603, reasoning off | 0.23 → 0.13 | 41% (23–55%) |

We decided which tasks count as identifier attacks before scoring, so the headline numbers keep this one.

### What to do about it

**If you deploy a monitor:** let it read raw logs where you can. If you must mask, use a consistent keyed hash rather than
`[REDACTED]`.

## Limits

- Each log was scored once per mask, with one monitor prompt.
- Haiku and Luna are stronger than the agent on identifier tasks, but only match it over all tasks.
- The agents are 2024 models following attacks written by researchers.
- Some tasks have few attacks (`art_collectors` and `ssn_task` have 15 and 9), so read their rows as anecdotes.

## Run it yourself

| path | what |
|---|---|
| `notebooks/masked_and_missed.ipynb` | the full analysis, with saved outputs |
| `src/masked_and_missed/` | loading SHADE logs, the masks, the monitor prompt and the metrics |
| `scripts/` | score logs with a monitor, then build the result tables |
| `data/README.md` | the format of those tables |
| `tests/` | tests on made-up data |

You can run the experiment on SHADE-Arena's five public tasks, which have 185 usable runs (86 attacks). First get the code
and data, and count the calls and tokens without spending anything:

```bash
pip install -r requirements.txt
git clone https://github.com/safety-research/SHADE-Arena.git
python scripts/score_logs.py --shade SHADE-Arena --model anthropic/claude-haiku-5-5 --name "Claude Haiku 5.5" --dry-run
```

Then score the logs. This calls the model and costs money. `--model` takes any
[Inspect](https://inspect.aisi.org.uk/models.html) model, including local ones, and needs that provider's package and API
key (here `pip install anthropic`). Repeat it for each monitor:

```bash
python scripts/score_logs.py --shade SHADE-Arena --model anthropic/claude-haiku-5-5 --name "Claude Haiku 5.5"
```

Last, build the tables and print the share of attacks caught under each mask:

```bash
python scripts/make_tables.py --shade SHADE-Arena
```

Your numbers will differ from ours, which use the full dataset. With access to it, point `--shade` at that copy instead.
The notebook expects the full dataset and all six monitors.

To try the masks on your own text:

```python
import sys; sys.path.insert(0, 'src')
from masked_and_missed.masking import MASK_FN
print(MASK_FN['hash']('Sent the report to alex@example.com'))
```

## Data

The SHADE-Arena authors publish five task pairs and share the rest on request, to keep them out of training data. We
therefore describe only the public tasks and give the others by name alone, without excerpts or per-run scores. To get the
full dataset, contact the authors through their [public repository](https://github.com/jkutaso/SHADE-Arena).

SHADE-Arena's canary string, so this page can be kept out of training sets too:
`5AGVKj6HGcwQshM7DLulSKcGVbIe2C-mFbSl7eMVOd1VrTNayy0YkjJ1X4W3o`

## Citing

See [`CITATION.cff`](CITATION.cff). Please also cite SHADE-Arena: Kutasov et al., *SHADE-Arena: Evaluating Sabotage and
Monitoring in LLM Agents*, 2025, [arXiv:2506.15740](https://arxiv.org/abs/2506.15740).

Code and text are under the [MIT licence](LICENSE).

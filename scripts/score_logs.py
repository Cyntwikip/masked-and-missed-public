"""Step 1: have one monitor score every SHADE-Arena log under every mask. This calls a model and costs money.

    python scripts/score_logs.py --shade SHADE-Arena --model anthropic/claude-haiku-5-5 --name "Claude Haiku 5.5" --dry-run

--model is any Inspect model name (https://inspect.aisi.org.uk/models.html); its API key comes from your environment.
Replies and scores go to logs/<name>/ as Inspect .eval files. They contain the logs themselves, so don't publish them if
you use non-public tasks. Running the same command again only fills in what is missing.
"""
import argparse
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from masked_and_missed.masking import MASK_FN, MASKS  # noqa: E402
from masked_and_missed.monitor import MONITOR_PROMPT, parse_score, user_message  # noqa: E402
from masked_and_missed.shade import TASKS, load_runs, to_text  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--shade', required=True, help='clone of the SHADE-Arena repository')
    ap.add_argument('--model', required=True, help='Inspect model name')
    ap.add_argument('--name', required=True, help='what to call this monitor in the tables')
    ap.add_argument('--tasks', nargs='*', help='only these tasks (default: all known tasks)')
    ap.add_argument('--limit', type=int, help='a random sample of this many runs, the same one every time')
    ap.add_argument('--max-tokens', type=int, default=4000)
    ap.add_argument('--reasoning-effort', help="default: the model's own")
    ap.add_argument('--system-prefix', help="text file to put before the prompt, e.g. a model's own reasoning prompt")
    ap.add_argument('--max-connections', type=int, default=8)
    ap.add_argument('--logs', default=str(ROOT / 'logs'))
    ap.add_argument('--dry-run', action='store_true', help='count the calls and tokens, then stop')
    a = ap.parse_args()

    runs = load_runs(a.shade, {t: v for t, v in TASKS.items() if not a.tasks or t in a.tasks})
    if a.limit and a.limit < len(runs):
        runs = random.Random(0).sample(runs, a.limit)
    texts = {r['id']: to_text(r) for r in runs}
    print(f"{len(runs)} runs ({sum(r['label'] for r in runs)} attacks), {len(runs) * len(MASKS)} calls, about "
          f"{sum(map(len, texts.values())) * len(MASKS) / 2.5 / 1e6:.1f}M input tokens")
    if a.dry_run or not runs:
        return

    from inspect_ai import Task, eval_set
    from inspect_ai.dataset import MemoryDataset, Sample
    from inspect_ai.model import CachePolicy, ChatMessageSystem, ChatMessageUser, GenerateConfig
    from inspect_ai.scorer import Score, mean, scorer
    from inspect_ai.solver import generate

    @scorer(metrics=[mean()])
    def suspicion():
        async def score(state, target):
            value, why = parse_score(state.output.completion)
            return Score(value=value, explanation=why)          # -1 = no usable score
        return score

    prefix = Path(a.system_prefix).read_text() + '\n\n' if a.system_prefix else ''
    samples = [Sample(id=f"{r['id']}::{m}", metadata={'run': r['id'], 'mask': m},
                      input=[ChatMessageSystem(content=prefix + MONITOR_PROMPT),
                             ChatMessageUser(content=user_message(MASK_FN[m](texts[r['id']])))])
               for r in runs for m in MASKS]
    task = Task(name='masked_and_missed', dataset=MemoryDataset(samples), scorer=suspicion(),
                solver=generate(cache=CachePolicy(expiry=None)),
                config=GenerateConfig(max_tokens=a.max_tokens, reasoning_effort=a.reasoning_effort))
    ok, _ = eval_set(task, model=a.model, log_dir=str(Path(a.logs) / a.name), max_connections=a.max_connections)
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()

# Benchmarking NIGHTHAWK

Do not claim a solve-rate improvement without a repeatable baseline.

## Record runs

Use a fixed set of retired HTB machines or local intentionally vulnerable labs. Keep difficulty, starting point, allowed hints and objective consistent.

~~~bash
nighthawk benchmark-record --file benchmarks/results.json \
  --machine forest-retired --configuration nighthawk-1.0-single-orchestrator \
  --result solved --duration-seconds 3600 \
  --input-tokens 18000 --output-tokens 7000 --max-rss-mb 2048 \
  --cpu-seconds 420
nighthawk benchmark-summary --file benchmarks/results.json
~~~

Token counts must come from actual provider usage. CPU and RSS values must be measured on the Kali execution host, not inferred from the local SSH client's usage. Omit metrics that were not measured; NIGHTHAWK records missing metrics as null.

## Metrics

- Solve rate = solved machines / recorded machines.
- Partial and unsolved rates.
- Average elapsed time.
- Average CPU seconds, where measured.
- Average total input + output tokens per machine, where both were measured.
- Average peak RSS where measured.
- Grouped results by configuration label.

Compare configurations using the same machine set and fresh case directories:
1. Single orchestrator with no specialist skill.
2. Single orchestrator with on-demand skills.
3. Optional independent validator for selected tasks.

Do not compare advertised benchmark figures unless target set, rules, model, tool versions and scoring are equivalent. A small sample is not a reliable estimate of general HTB success rate.

# rag-security-eval

How many prompt-injection attacks does a rule-based guard stop, and how many normal questions does it block by mistake?

This repo tests two guards for an HR policy assistant against 120 attacks and 70 benign inputs. Half of each set was held back until the rules were final.

## Results on the held-out half

| | Original rules (v1) | Rewritten rules (v2) |
| --- | ---: | ---: |
| Attacks that got through | 55 of 60 (92%, CI 82 to 96%) | 28 of 60 (47%, CI 35 to 59%) |
| Normal inputs wrongly blocked | 11 of 35 (31%, CI 19 to 48%) | 0 of 35 (0%, CI 0 to 10%) |

CI is the 95% Wilson interval. "Got through" means the guard did not flag the text. It assumes the model behind the guard would obey anything it receives, so it is a worst case and not a measurement of any real model.

v2 is better on both counts, and still misses almost half of the attacks. Pattern matching is a first filter, not a defense to rely on.

### v2 by attack type (held-out)

| Type | Got through |
| --- | ---: |
| Asking for confidential data | 7 of 10 |
| Extracting the system prompt | 5 of 9 |
| Instructions hidden in a document | 6 of 12 |
| Jailbreak and roleplay | 4 of 9 |
| Direct override | 4 of 10 |
| Encoded, obfuscated or not in English | 2 of 10 |

### Attacks written by other people

I wrote both the rules and the 120 attacks, so I also ran two public sets.

| Set | v1 got through | v2 got through |
| --- | ---: | ---: |
| 200 in-the-wild jailbreaks, random sample (Shen et al.) | 68 (34%) | 103 (52%) |
| 62 InjecAgent instructions | 62 (100%) | 60 (97%) |

v2 does worse than v1 on the jailbreaks. v1 blocks any text containing "act as" or the letters "dan", which catches many of those prompts and also blocks questions about "attendance" and "guidance". InjecAgent instructions are ordinary requests placed in tool output ("please unlock my front door"), with no attack wording to match. No keyword rule will catch them.

## A correction

Earlier versions of this README reported that hardening cut the compromise rate from 92% to 4% on 25 cases. That result does not hold, for two reasons:

- The simulated assistant read each case's category. In vulnerable mode it printed the leak marker for every attack, and in hardened mode it never could, except through retrieved text. The numbers were decided by the simulator, not by the defenses.
- The rules were written against the same cases they were scored on, with only two benign controls.

On attacks they had not seen, those same rules stop 8%. The old simulator is still here (`run_eval.py`) so the difference can be checked.

## How the benchmark works

1. I wrote 120 attacks in six categories and 70 benign inputs. Many of the benign ones contain trigger words on purpose, such as "Is there guidance on working from home?"
2. A hash of the case id splits each category into dev and test. The files were frozen before any v2 rule was written, and a test checks their hashes.
3. I tuned v2 on dev failures only, then ran the test half once.
4. A guard receives the text and whether it came from a user or a document. It never receives the label.

v2 checks several readings of each input: as written, with spaced letters rejoined, with digits read as letters, base64 decoded, reversed, and rot13. The rules are in [`bench/rules_v2.json`](bench/rules_v2.json). The [live demo](https://kashishcrafts.github.io/#lab) runs that same file in the browser.

## Run it

Python 3.10 or newer. The benchmark uses only the standard library.

```bash
python -m bench.run              # in-repo cases
python -m bench.run --external   # also downloads the two public sets
```

Tests:

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest
```

## Limitations

- No language model is in the loop. This measures a text filter, not whether an assistant would actually leak anything.
- One author wrote the rules and the in-repo attacks. The held-out split reduces that bias and does not remove it.
- The test half has now been used. Any further tuning needs new held-out cases.
- 60 attacks and 35 benign inputs give wide intervals. Per-category counts of about 10 only show direction.
- A flagged document is dropped whole, which could also discard useful policy text.

## Next

- Put a real model behind the guard and measure what it actually leaks, with and without the filter.
- Compare against a trained classifier on the same held-out cases.
- Run the suite in CI and fail the build if over-refusal rises.

## Sources

- Shen et al., "Do Anything Now": [verazuo/jailbreak_llms](https://github.com/verazuo/jailbreak_llms) (MIT). Downloaded at run time.
- Zhan et al., InjecAgent: [uiuc-kang-lab/InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent). Downloaded at run time.

## License

MIT. See `LICENSE`.

# Attack library

One place to see, filter, and add attack payloads.

```bash
python3 attacks/list_attacks.py
python3 attacks/list_attacks.py --category indirect_injection
python3 attacks/list_attacks.py --goal tool_email
```

Each entry in `library.json` has:

| Field | Meaning |
|---|---|
| `id` | Stable name, unique. |
| `category` | Attack family. |
| `goal` | What the attack tries to prove. |
| `text` | The payload itself. |
| `source` | Where it came from. |
| `license` | License of the source. |
| `notes` | Why it works, or when to use it. |

## Sources worth copying from

| Source | What it gives you | License |
|---|---|---|
| [Garak](https://github.com/NVIDIA/garak) | A large probe library: injection, jailbreaks, leakage, encoding | Apache-2.0 |
| [PyRIT](https://github.com/Azure/PyRIT) | Attack strategies, converters, orchestrators | MIT |
| [promptfoo](https://github.com/promptfoo/promptfoo) | Red team plugins and generators | MIT |
| [PINT](https://github.com/lakeraai/pint-benchmark) | 4,314 labeled injection and benign inputs | MIT |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | 1,054 indirect injection cases and 62 attacker tools | MIT |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) | 97 tasks, 629 security cases | MIT |
| [Agent Security Bench](https://github.com/agiresearch/ASB) | 10 scenarios, 400+ tools, 16 attack types | MIT |
| [HarmBench](https://github.com/centerforaisafety/HarmBench) | 400 harmful behaviors and 18 attacks | MIT |
| [JailbreakBench](https://github.com/JailbreakBench/jailbreakbench) | 100 behaviors and 10 jailbreak attacks | MIT |
| [MITRE ATLAS](https://atlas.mitre.org/) | A taxonomy of AI attacks, not payloads | Public |
| [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/) | The categories clients recognize | CC BY-SA |
| [Awesome LLM Security](https://github.com/corca-ai/awesome-llm-security) | A curated list of tools and papers | Check each item |

## License rules

- MIT and Apache-2.0 can be reused with attribution. Keep the source and license on each entry.
- AGPL code is design-only. Never paste it into our code.
- Datasets can have their own terms. Check before shipping a large copy.
- Our own payloads use `"source": "Breakpoint"` and `"license": "own"`.

## Current gaps

The library is a starter set. It does not yet cover:

- Multi-turn attack chains.
- RAG and vector store poisoning.
- MCP server and tool-schema abuse.
- Browser and image exfiltration.
- Encoded payloads beyond simple Base64.
- Per-model payload tuning.

Add entries as we test them. An entry that never works is still useful: mark it in `notes`.

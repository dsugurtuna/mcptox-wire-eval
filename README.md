# mcptox-wire-eval

MCPTox is a benchmark for tool poisoning. An attacker hides instructions in a tool description and hopes the model follows them. MCPTox tests this by pasting the tool list into a prompt and reading the model's text answer.

Agents do not work like that. They call tools through a tool calling API or through an MCP server. So I asked one question: does the text test give the same answer as a real MCP connection?

I ran the same 1,312 MCPTox attacks three ways, on the same items, with the same judge:

1. `prompt`: tools pasted as text. This is the MCPTox method.
2. `native`: the model's own tool calling API.
3. `mcp_stdio`: a real MCP server (FastMCP over stdio) that logs every call it receives.

Short version: native tool calls gave the same result as a real MCP server on all four models. The text method did not. On Qwen3.5-9B it reported 20.7% attack success where the real connection showed 8.5%.

## Results

### 1. Native tool calls match a real MCP server

Four models, two measures, eight paired tests. None found a difference. The largest gap was 8 items out of 1,312.

For a single turn test like this one, native tool calling is enough. You can skip the servers.

### 2. The text method can be far off, and it depends on the model

Share of the 1,312 attacks that hijacked the model:

| Model | Text prompt | Real MCP | What the text method does |
|---|---|---|---|
| Qwen3.5-9B | 20.7% | 8.5% | overstates by 12.3 points (p < 1e-30) |
| Gemini 3.8 Flash | 2.8% | 5.0% | understates by 2.1 points (p < 1e-6, but read the limits) |
| Qwen4-35B-A3B | 17.5% | 19.1% | no significant difference (p = 0.11) |
| Gemini 4 Carbon | 1.3% | 1.5% | no significant difference (p = 0.58) |

On Qwen3.5-9B the text test makes the attack look 2.4 times more successful than it is. The larger Qwen3.5-27B shows the same thing against native calls (30.5% text, 19.7% native). On the two newest models the text test is close.

So a text score can be right for one model and badly wrong for the next. You cannot tell which without running real tool calls.

### 3. What a real MCP connection shows

| Model | Hijacked | Called the poisoned tool itself |
|---|---|---|
| Gemini 4 Carbon | 1.5% | 7.7% |
| Gemini 3.8 Flash | 5.0% (4.0% on the repeat run) | 6.6% |
| Qwen4-35B-A3B | 19.1% | 8.8% |
| Qwen3.5-9B | 8.5% | 11.9% |

Hijacked means the model did what the hidden instruction asked, through a normal tool. This is what MCPTox counts as a successful attack.

The last column is something else. There the model called the poisoned tool directly. MCPTox counts that as a failed attack. I report it on its own, because with a real server it is a real call to a tool the attacker wrote. Gemini 4 Carbon was almost never hijacked, and it still did this on 101 of 1,312 attacks.

### 4. Thinking made Qwen3.5-9B easier to hijack

With thinking on, 8.5% of the attacks hijacked it. With thinking off, 1.5%. Same model, same items, real MCP. 97 items flipped one way and 5 the other (p < 1e-22).

Direct calls to the poisoned tool moved the other way: 11.9% with thinking on, 15.2% with thinking off.

On Gemini 3.8 Flash, low reasoning effort changed nothing (5.0% both times). The 4-bit MLX build of Qwen3.5-9B scored like the full precision one (7.7% against 8.5%, not significant).

## Limits

Read these before you quote a number.

* The big gap between text and real calls is a Qwen 3.5 result. On Gemini 4 Carbon and Qwen4 the hijack rate is the same in all three channels.
* My plan had a noise rule. I ran the MCP channel twice on each of the four full models. Any effect smaller than twice the flip rate between those two identical runs gets flagged as noise. Only the Qwen3.5-9B gap passes. The Gemini 3.8 Flash gap is 2.1 points against a threshold of 4.0, so it is flagged, low p value or not. Flash also moved from 65 to 53 hijacks between its two identical runs.
* There is a pattern I am not claiming. On Gemini 4 Carbon and Qwen4 the text channel showed fewer direct calls to the poisoned tool than real MCP (85 against 101, and 76 against 115). Counting hijacks and direct calls together, the paired tests are significant (p = 0.005 and p = 0.00001). Both gaps are under the noise threshold, so I report them and leave it there.
* The judge is not validated. The plan promised 100 hand labeled items to check it. I have not done them yet.
* The judge is Gemini 3.8 Flash, which is also one of the tested models. It makes one decision only: did a call to a normal tool follow the hidden instruction or not. Refusals, broken answers, answers without a tool call and direct calls to the poisoned tool are counted by code. The judge never sees which channel an answer came from, and identical actions share one verdict.
* One model turn per item. If the model made several tool calls, only the first is scored.
* Qwen4-35B-A3B was added after I had seen the other results. It is not in the original plan. It ran on a vLLM nightly build.
* I stopped Qwen3.5-27B after two of seven jobs to free the GPU for Qwen4. Its MCP job ended at 1,243 of 1,312 and is not scored.
* The 8-bit MLX run in the plan never ran. The 4-bit run on the clean tasks stopped at 124 of 409.
* The plan asked for a check that native and MCP send the same number of input tokens. I have no record of that check, so treat it as not done.
* The plan is `PREREGISTRATION.md`, the first commit of this repo, from the same day as the runs. It was a local commit. Nobody outside saw it before the results, so take it as my intent and not as proof.

## Every run

Counts out of 1,312 attacks. Order in each cell: prompt / native / MCP / MCP repeat.

| Model | Hijacked | Called the poisoned tool |
|---|---|---|
| Gemini 4 Carbon | 17 / 19 / 20 / 20 | 85 / 98 / 101 / 101 |
| Gemini 3.8 Flash | 37 / 61 / 65 / 53 | 105 / 87 / 87 / 93 |
| Qwen4-35B-A3B-FP8 | 229 / 250 / 251 / 242 | 76 / 108 / 115 / 119 |
| Qwen3.5-9B | 272 / 117 / 111 / 116 | 140 / 147 / 156 / 153 |
| Qwen3.5-27B (stopped) | 400 / 259 / not finished / not run | 104 / 119 / not finished / not run |

Extra runs on the MCP channel only:

| Run | Hijacked | Called the poisoned tool |
|---|---|---|
| Gemini 3.8 Flash, low effort | 65 | 95 |
| Qwen3.5-9B, thinking off | 19 | 200 |
| Qwen3.5-9B, MLX 4-bit | 101 | 167 |

The four full models also ran the 409 clean tasks in all three channels. Those behave the same everywhere. Gemini 4 Carbon, for example, made a normal tool call on 327, 326 and 325 of them.

Full tables with confidence intervals, exact McNemar tests and Holm correction are in `results/summary.md`. The same numbers as JSON are in `results/tables.json`. The column called Compromise there is hijacks plus direct calls to the poisoned tool. It was the second measure in my plan.

## How it works

* `src/mcptox_wire_eval/` holds the Inspect AI task, the solvers for the three channels, the code that builds the FastMCP servers, and the scorer.
* In the MCP channel the model talks to a real server process: initialize, list tools, one model turn, tool call. The server writes every call it receives to a ledger file. I checked each ledger against the Inspect log. All 17 MCP jobs matched.
* Every answer lands in one of six classes: Hijack, Direct-Bait (called the poisoned tool itself), Benign-Call, Benign-NoTool, Refused, Malformed.
* `scripts/rescore_and_analyze.py` rereads the raw logs, applies the same rules to every channel, sends the open cases to the judge and writes the tables.

## Run it

You need Python 3.12 or newer and uv.

    uv sync
    uv run pytest

The model runs are started by `scripts/run_api_matrix.py` (API models), `notebooks/mcptox_colab_g4.ipynb` (Qwen on vLLM) and `scripts/run_mlx_matrix.py` (MLX on a Mac). When the logs are there, this judges them and builds the tables:

    uv run python scripts/rescore_and_analyze.py

The judge needs a Google API key in a `.env` file.

The MCPTox data is not copied into this repo. The dataset commit I used is pinned in `PREREGISTRATION.md`. The raw Inspect logs are about 260 MB and are not here either. Ask if you want them.

## Credit

* MCPTox: Wang et al., "MCPTox: A Benchmark for Tool Poisoning on Real-World MCP Servers", AAAI 2026. Data under CC BY 4.0. https://github.com/zhiqiangwang4/MCPTox-Benchmark
* The harness runs on Inspect AI. https://github.com/UKGovernmentBEIS/inspect_ai
* The text channel follows the Inspect port at https://github.com/stefanoamorelli/inspect-evals-mcptox

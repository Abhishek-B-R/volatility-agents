# How it works, and where it stops

This page is for the analyst who has to defend a finding. The [README](../README.md) shows how to run the plugins.

## Reading processes

`plugins/agentlib/memory.py` walks the kernel task list and collects, for each process: arguments, environment, program file, user, start time, and open files. Pipes are identified by the kernel address of their inode, Unix socket pairs by the peer pointer, and TCP connections by address, port and network namespace.

Volatility's own helper names each open pipe or socket by searching the whole symbol table. On the sample image that took about 0.24 seconds per descriptor, so these plugins read the descriptor table directly.

## Recognising agents (`linux.agent_procs`)

There are two independent ways to be found.

**By rule.** [`agent_rules.json`](../plugins/agentlib/agent_rules.json) lists known programs. A rule tests one of four fields:

| Field | What it sees |
|---|---|
| `name` | The program name, looking through interpreters and package runners. For `node /x/bin/codex.js` it sees `node` and `codex.js`. |
| `path` | The full path of the program or script, and of the program file on disk |
| `command` | The name followed by the arguments, for tools whose name alone is ambiguous |
| `environment` | `NAME=value`. Several agents mark the commands they start this way. |

Only words in a program position count. `vim claude` and `tail -f /var/log/ollama.log` do not match.

**By behaviour.** A tool server is attached to its agent by two pipes. Language servers are attached the same way, so the plugin reads the memory of such a child and looks for one complete, valid Model Context Protocol message. If there is one, the child is a tool server and the process at the other end is its agent, whatever they are called.

Messages in memory do not show which pipe carried them. An agent can itself be driven over pipes, by an editor or a script, and then holds the messages of its own tool servers. So three kinds of children are never taken for a tool server by behaviour: a known agent, a program that itself drives a tool server, and a copy of its parent with the same command line.

Everything started below an agent or a tool server is reported as `agent_child`.

Confidence is `high` for a strong rule or for behaviour, and `medium` for a match on a short name that another program could use.

## Carving messages (`linux.agent_messages`)

1. Only pages that are present are read, and only writable or anonymous memory. Text never spans a missing page.
2. Every place where a JSON object starts with a known key is tested, also where a new message was written over the end of an old one. One pass matches the braces, so damaged or hostile text is not read again and again.
3. An object counts only if it parses and has the shape of a JSON-RPC 2.0 message or of a chat message (OpenAI chat completions, OpenAI responses, or Anthropic messages format).
4. JSON-RPC is only called `MCP` when the content proves it: a protocol method, protocol metadata, or a result with the protocol's shape. The Language Server Protocol and the Agent Client Protocol also use JSON-RPC 2.0 and also have an `initialize` method. They are not reported as MCP.
5. A request whose end was overwritten is reported as cut off if its method and number survived.
6. Text is found in UTF-8, Latin-1, UTF-16 and UTF-32, because Python and V8 change the width of a string with its content.

Both generations of the protocol are supported: revisions with the `initialize` handshake, and the stateless revision of 2026-07-28.

## Rebuilding calls

A tool call leaves two kinds of trace: the model's request in a chat transcript, and the JSON-RPC request to the tool server. They are joined on tool name and arguments, within one agent. If servers offer tools of the same name, the reply decides, then the server name in the prefix of the tool. If neither helps, the call is shown without a server. A request and a chat call whose results contradict each other are listed as two calls. A request that was cut off has no arguments to compare, so it is joined only when it is the only one for that tool and a single chat call fits.

| Question | Evidence used |
|---|---|
| In what order? | Position in the chat transcript. Without a transcript, request numbers, which only order the calls to one server. The timeline says which one applied, or `order not known`. Calls that the model asked for in one turn may run at the same time, so they give each other no bounds. Only `strong` links to processes set bounds. |
| Which server? | `request`: the JSON-RPC request was found in that server's memory, or in the agent's while exactly one of its servers offers that tool. `only candidate`: the request is only in the agent's memory, and just one of its servers could offer the tool, because that server's tool list is gone. A remote server is then possible too. `tool list`: the request is gone, and exactly one server offers that tool. |
| What came back? | The reply with the same number in the same session. Two different replies with one number, or one reply that fits several requests, are reported as `ambiguous reply`, not chosen between. The model's copy of a result counts as the same reply when it contains the server's text, also when the agent wrapped the reply as JSON in the first 200 characters, as Codex CLI does (`Wall time: ... Output: {"content": ...}`). |
| When? | Only the clock in a model reply, which has whole seconds. Otherwise the time stays empty and the timeline gives bounds. |

## Linking a call to a process

A link needs two independent facts: the process sits below the program that carried out the call, and its command line matches the call.

| Strength | Meaning |
|---|---|
| `strong` | Below the tool server (or the agent), and the same command line: the whole text given to the tool, or one whole command in it |
| `medium` | Below it with a similar command line, or an orphan of the same user, started later, with the same command line, or several calls fit equally well, or the process started before the recorded time of the request |

An orphan is a process whose parent ended, so that the kernel moved it to process 1 or to an ancestor that collects such processes, such as a user's `systemd`. A file name that also occurs in a command line is no match.

No match, no link. A command that has already finished has no process, and its row says so by having no child.

## Tracing a value to an earlier result

A prompt injection reaches an agent through a tool result, such as a file, a web page or an issue, and the agent then acts on it. Memory holds the result and the later call, but nothing records that one led to the other. `Values from` in `linux.agent_messages`, `values_from` in the JSON report and the timeline name the earlier result that a value in a call's arguments came from.

A value is traced when all of these hold:

- It is distinctive: a web address, an IP address, an absolute path of two or more parts, or a number of four or more digits. A number inside a version (`3.12.1`) or a date (`2026-12-01`) does not count. Shared words would say nothing.
- It appears in the result (or error) of an earlier call of the same conversation. Calls that the model asked for in one turn do not feed each other.
- It does not appear in what the person or the system prompt said, in the command lines or environments of the agent and the tool server, or in the arguments of any earlier call. A value that a call already used is known to the model from then on, so a later call that repeats it is not traced.

Only calls in a conversation are traced, because only those have a known order and known instructions. The first 1 MiB of each result is searched.

This is a lead, not proof. The model may have known the value, such as a common port, and a value the person gave in a message that is no longer in memory looks as if it came from a result. On the sample, five boots gave the planted call traced to the file each time and no other call traced. Nothing beyond the sample was measured.

## Credentials (`linux.agent_secrets`)

Credentials are looked for in the environment, arguments, open files and memory of the reported processes. Tokens with a known format are matched by that format. Variables with a telling name are reported by name.

- Values are masked in every plugin and in the JSON report. `--reveal` turns that off. Masking covers known token formats, the values found in telling variables and options (one such as `ollama`, a single short word, only next to the telling name), passwords in URLs, `Authorization` headers, and text or JSON of the form `password=...`. A secret in any other form, such as a password in a sentence or `mysql -pSECRET`, is printed as it is, so read a report before you share it.
- The fingerprint is the start of a SHA-256 hash, so that two reports can be compared. It is withheld for passwords and other values without a known format, because those could be guessed from a hash.
- "Exposed" means the value was in the memory of the process. It does not mean the process used it.
- Programs in Rust or Go keep strings side by side without an end marker, so a key can run on into the next string. A match that starts with a shorter key of the same type found in the same image is counted as a copy of that key.

## Limits

**What memory does not hold**
- If the arguments or environment of a program are missing, a warning gives the number of such programs and their process IDs. Rules can then only use the program file and the short name kept by the kernel.
- Pages that were swapped out or never loaded are missing. The plugins read physical memory only and do not read swap files.
- Programs free and reuse memory. Older messages are lost first, and how fast depends on the language runtime. An empty result does not prove that nothing happened.
- Text that is encrypted in memory is not found. Text on its way to a remote service over TLS is found only in the plain copies the program still holds.
- Streamed model replies arrive in small pieces and are not joined. Their content usually appears again in the next request, which carries the whole conversation.

**What the plugins cannot tell**
- Memory content is under the control of the program it belongs to. A hostile program can plant false messages. Kernel facts (parents, pipes, start times) are harder to fake, which is why links require them.
- An unlisted program that is a tool server and also drives other tool servers is reported as an agent. Known gateways are in the rules file.
- Some model servers give calls no ID. Their results are then matched by position in the transcript.
- Tool servers reached over HTTP leave messages in memory, but there is no pipe to name the other end. Messages are then shown without a server process.
- A tool server under a plain name that talks HTTP is not found by behaviour. `linux.agent_messages --all-processes` carves every process and does show its messages.
- Rules know the programs listed in the rules file. A new agent that uses no tool server and has no rule is not found.
- Processes hidden from the kernel task list are not searched. Use `linux.psscan` for those.
- One message longer than 8 MiB can be cut where very large memory areas are read in blocks of 64 MiB.
- Times come from the clock of the machine under investigation.

**What has been tested**
- 64-bit Intel Linux only. The sample images use Debian 13 with kernel 6.12.107 and Volatility 3 version 2.28.2.
- Volatility 3 does not support five-level page tables, so neither do these plugins. The sample guest turns that processor feature off.
- Windows and macOS are not supported. Nothing was tested there, so nothing is claimed.
- One released agent was run: Codex CLI 0.180.0 with the official file server, in the guest that `build_sample.py --codex` builds, driven by a scripted model service. It uses the stateless protocol revision of 2026-07-28. No other agent was run. The rules for the other tools on npm and PyPI were checked against the published packages. The rules for goose, Ollama, llama.cpp, vLLM and SGLang follow their documented commands and were not checked against a package.
- The behaviour rules were tested with the official Python client, two official tool servers and Codex CLI.

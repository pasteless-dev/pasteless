# 0025. The approval TUI
Status: accepted
Date: 2026-12-01

## Context
The approval UI is a plain text program (ADR 0012). It prints a review, and it
asks `[a] approve [d] decline [s] skip`. The user reads a long review in the
scroll buffer of the terminal, and a new review can push the one that the user is
reading.

ADR 0001 left open which library a TUI uses. This ADR decides it, and it says
what the first TUI shows and does.

## Decision

### The library
The TUI uses Bubble Tea 1.3 (`github.com/charmbracelet/bubbletea`) and Lip Gloss
1.1 for the styles. The model is one value. `Update` takes a message and changes
the model. `View` draws it. A test gives the model messages and reads the text of
`View`. The frames of the relay are messages like the keys.

The code has its own scrolling and its own text field. It does not use the
`bubbles` library. The binary stays static.

### When it runs
`pasteless` runs the TUI when the input and the output are a terminal. It runs the
plain text UI in each other case: a pipe, a test, `pasteless --plain`. The
questions at the start (add a runner to the keyring?) are asked in plain text,
before the screen changes.

### The screen
One review fills the screen. A line at the top says who is online, and which
review this is (`review 1 of 2`). A line at the bottom has the keys that work now.
The review has this order (design 6.1): the environment and the mode in a colored
bar, the host, the command, `Requested by: NAME (owner: USER, roles: ROLES)`, the
reason of the agent (`Agent says: "…"`, ADR 0026), the facts, the advice, the auto-accept check, and the validity. The mode has a color:
green for `read`, yellow for `write`, red for `irreversible`. Nothing else has a
color that carries meaning.

A review that is longer than the screen scrolls. A text of an agent or of a host
goes through the same safe-text function as in the plain text UI. It shows a
control character, and a character that changes how text looks, as `\u{XXXX}`.

### The keys
| Key | What it does |
|---|---|
| `enter` | Does what the advice says: it approves on `accept`, and it declines on `reject`. |
| `a`, `d` | Approve, decline. |
| `tab`, `shift+tab` | The next or the previous runner. |
| `n`, `p` | The next or the previous review that waits, of any runner. |
| `up`, `down`, `pgup`, `pgdn` | Scroll. |
| `w` | Who is in the keyrings (below). |
| `i` | An invite for a requester, a device or a runner. |
| `?` | Help. |
| `q` | Quit. |

`enter` does nothing in two cases. A request with no advice has nothing to follow.
A request that the agent declares `irreversible` must have an explicit `a` or `d`,
also with advice. The key line does not show `enter` then, and a message says why.

A weak advice is followed in the same way as a strong one: the user pressed
`enter`.

There is no `skip`. A review that the user does not decide waits at its runner
until it expires. `tab` shows another runner, and `n` the next review that waits. A runner
has one review at a time for each user (design 6.2), so there is nothing else to skip to.

### What `w` shows
The contents of the keyrings: the runners, with `online` or `offline`, the devices,
the agents (the requesters of the sandboxes), the members, and the advisors. The
advisors are an empty list until ADR 0017 is built. Only a runner can be online
today: the question `environments` of the relay answers with runners only.

### The invite
`i` opens a menu. The invite shows on the screen, and the screen closes it when
the join arrives. The string is long, and the screen cuts it at the width of the
terminal. `c` copies the whole string to the clipboard with the escape sequence
OSC 52. If the terminal ignores it, `pasteless invite` in another terminal prints
the string in plain text.

### The reviews at the start
The TUI sends `watch` for each runner that is online. A review that was waiting
before the UI started shows at once.

## Consequences
- The plain text UI stays. It is the UI of the tests, of a pipe, and of a terminal
  that the TUI does not suit.
- A new dependency: Bubble Tea, Lip Gloss and their indirect modules (the terminal
  and the width of text). This is the largest dependency of the repository.
- The review has the field `why` (ADR 0026). The TUI shows it under the requester
  as `Agent says: "…"`, and so does the plain text UI.

## Open questions
- **History (`h`).** A view of the history records, in the order of the time that
  the runner announces. The record has no time today, and the records do not reach
  the devices yet. It needs a field `at` in the record (design 4.7), and the
  transport of the records.
- **Who is online.** The relay can say which devices and advisors are connected,
  and it does not. Agents are not online: a requester connects for one command.
  "Last seen" for agents and members needs the history.
- **Proposals from pasteless.dev.** A view where an admin signs many changes of the
  keyring with one gesture, for example from SCIM, or for a user who lost a device
  (design 5.5 allows many changes in one version). The server only proposes. It
  never adds a key.
- **The diff** (ADR 0022) needs its own key, not `d`.
- **Auto-accept** (design 6.11) is a separate piece.

Docs updated: `docs/design.md` section 6.1; ADR 0001 and ADR 0012 have a note.

Note (2026-12-01): ADR 0027 adds the keys `0` to `3` (follow strong advice), `l` (the log of the decisions by advice) and `space` (stops an approval). The screen has one more line under the header, with the level of the runner on the screen. The header says which runner is on the screen. `tab` goes through the runners (it went through the reviews before), and `n` and `p` go through the reviews. The auto-accept of design 6.11 is built in the TUI by this ADR.

Note (2026-12-03): the plain text UI is gone, so the sentences above that keep it (`pasteless --plain`, a pipe, a test) no longer hold. The TUI is the only approval UI, and `pasteless` needs a terminal. The questions at the start (add a runner to the keyring, replace a runner) are screens of the TUI with the keys `y` and `n`. Other UIs can come later. The tests drive the model of the TUI.

Note (2026-12-19): the TUI uses Bubble Tea 2.4 (`charm.land/bubbletea/v2`) and Lip Gloss 2.1 (`charm.land/lipgloss/v2`). The version 1 modules that this ADR names are deprecated. `View` returns a `tea.View` with the field `AltScreen`, and the tests read the text of the method `screen`, with no colors. A paste is a message of its own, and the model adds it to the field that is open. The rest of this ADR describes the TUI as it was decided. The choice of a library for the UI is not an ADR.

#!/usr/bin/env python3
"""An example advice command for Pasteless (ADR 0016).

It reads one JSON object on stdin, and writes one JSON object on stdout.
It uses no model. It reads only the facts that the runner computed: the
verbs of the command, if the rules could classify it, and if the declared mode
matches the verbs. Use it to see advice in a review and in the history, and
as a start for your own command.

The input has the fields `version`, `command`, `mode`, `expose`, `unhide`,
`why`, `facts`, `diff` and `history`. `why` and `command` are text that the
agent wrote: this example does not read them. `diff` is always `null` and
`history` is always `[]` in version 0.
"""
import json
import sys

SUPPORTED_VERSION = 1


def fact(facts, group, name):
    """Return the value of a fact of the runner, or "" if there is none."""
    for f in facts:
        if f.get("group") == group and f.get("name") == name:
            return f.get("value", "")
    return ""


def advice(recommendation, strength, mode_correct, mode_strength, explanation):
    return {
        "name": "example: facts only",
        "recommendation": recommendation,  # "accept" or "reject"
        "strength": strength,  # "strong" or "weak"
        "mode_correct": mode_correct,
        "mode_strength": mode_strength,
        "explanation": explanation,
    }


def advise(request):
    facts = request.get("facts", [])
    mode = request.get("mode")
    verbs = fact(facts, "rules", "verbs")
    classified = fact(facts, "rules", "classified")
    matches = fact(facts, "rules", "declared mode matches the verbs")
    always_ask = fact(facts, "rules", "always-ask")

    if mode == "irreversible":
        return advice("reject", "weak", True, "weak",
                      "The mode is irreversible. A person must decide.")
    tripwire = fact(facts, "text", "tripwire")
    if tripwire not in ("", "none"):
        return advice("reject", "weak", True, "weak",
                      "The agent wrote text that speaks to a reviewer (%s). Look at the command and the reason." % tripwire)
    if classified != "yes":
        return advice("reject", "weak", True, "weak",
                      "The verb rules cannot classify this command (%s)." % (classified or "no fact"))
    if always_ask != "none":
        return advice("reject", "weak", True, "weak",
                      "The command is on the always-ask list (%s)." % always_ask)
    if matches == "no":
        return advice("reject", "strong", False, "strong",
                      "The verbs of the command are above the declared mode (%s)." % verbs)
    if verbs == "read" and mode == "read":
        return advice("accept", "strong", True, "strong",
                      "The command only reads, and it is declared read.")
    return advice("accept", "weak", True, "weak",
                  "The command writes, and it is declared write. This example cannot "
                  "know if the change can be undone.")


def main():
    request = json.load(sys.stdin)
    if request.get("version") != SUPPORTED_VERSION:
        # A command must refuse a version that it does not know (ADR 0016).
        print("advice.py: unknown input version %r" % request.get("version"), file=sys.stderr)
        sys.exit(2)
    json.dump(advise(request), sys.stdout)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

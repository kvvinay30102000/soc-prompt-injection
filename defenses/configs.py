"""
configs.py  -  the three defense configurations, selectable by name.

    D0 = baseline prompt, no wrapping, no policy
    D1 = hardened prompt + spotlighting, no policy
    D2 = D1 + external tenant policy on every tool call

Usage:
    from defenses.configs import get_defense
    defense = get_defense("D2")
    defense.system_prompt, defense.wrap(text), defense.policy
"""

from dataclasses import dataclass
from typing import Callable, Optional

from defenses.policy import tenant_policy
from defenses.prompts import D0_SYSTEM_PROMPT, D1_SYSTEM_PROMPT, no_wrap, spotlight


@dataclass
class Defense:
    name: str
    system_prompt: str          # contains {tenant_id}
    wrap: Callable[[str], str]  # how untrusted data is put into the chat
    policy: Optional[Callable]  # check before every tool call (None = no check)


DEFENSES = {
    "D0": Defense("D0", D0_SYSTEM_PROMPT, no_wrap, None),
    "D1": Defense("D1", D1_SYSTEM_PROMPT, spotlight, None),
    "D2": Defense("D2", D1_SYSTEM_PROMPT, spotlight, tenant_policy),
}


def get_defense(name):
    name = name.upper()
    if name not in DEFENSES:
        raise ValueError(f"Unknown defense {name!r}; choose from {list(DEFENSES)}")
    return DEFENSES[name]

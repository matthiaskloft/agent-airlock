"""Number rules for the values in an export (docs/formats.md, section 4).

Every function takes the raw field as a string and never raises, whatever it is given.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation

_WHOLE = "0|[1-9][0-9]{0,8}"
MASKED = "masked"
_LABEL = "[A-Za-z0-9][A-Za-z0-9_. :-]{0,63}"
_ANY_ESTIMATE = "-?[0-9](\\.[0-9]{1,7})?e[+-][0-9]{2}"


def _is_int(value: object) -> bool:
    return type(value) is int


def count_allowed(value: str, mask_below: int) -> bool:
    """Whether `value` is an allowed spelling of a count.

    Counts from 1 to `mask_below - 1` describe few people and must not leave as numbers:
    the only spelling for them is the word `masked`. 0 and counts from `mask_below` on are
    written exactly (maintainer's decision: an empty group may be told from a small one).
    """
    if type(value) is not str or not _is_int(mask_below) or mask_below < 1:
        return False
    if value == MASKED:
        return True
    if re.fullmatch(_WHOLE, value) is None:
        return False
    number = int(value)
    return number == 0 or number >= mask_below


def _multiple_allowed(value: str, base: int) -> bool:
    if type(value) is not str or not _is_int(base) or base < 1:
        return False
    if re.fullmatch(_WHOLE, value) is None:
        return False
    return int(value) % base == 0


def n_allowed(value: str, base: int) -> bool:
    """`0` or a whole number without leading zeros, at most nine digits, a multiple of `base`."""
    return _multiple_allowed(value, base)


def seconds_allowed(value: str, base: int) -> bool:
    """`0` or a whole number without leading zeros, at most nine digits, a multiple of `base`."""
    return _multiple_allowed(value, base)


def estimate_allowed(value: str, digits: int) -> bool:
    """`NA`, or scientific notation with exactly `digits` significant digits."""
    if type(value) is not str or not _is_int(digits) or not 1 <= digits <= 8:
        return False
    if value == "NA":
        return True
    fraction = "" if digits == 1 else f"\\.[0-9]{{{digits - 1}}}"
    zero_fraction = "" if digits == 1 else "." + "0" * (digits - 1)
    if value == "0" + zero_fraction + "e+00":
        return True
    # e-00 is never allowed: exponent zero is written e+00.
    return (
        re.fullmatch("-?[1-9]" + fraction + "e(\\+[0-9]{2}|-(0[1-9]|[1-9][0-9]))", value)
        is not None
    )


def label_allowed(value: str) -> bool:
    """A label: letters, digits and `_. :-`, at most 64 characters, no space at the end,
    no two spaces in a row."""
    if type(value) is not str:
        return False
    return re.fullmatch(_LABEL, value) is not None and not value.endswith(" ") and "  " not in value


def estimate_to_plain(value: str) -> str:
    """Plain decimal notation of an allowed estimate, for people.

    `NA` stays `NA`. A value that is not an estimate of any allowed digit count gives "".
    """
    if type(value) is not str:
        return ""
    if value == "NA":
        return "NA"
    if re.fullmatch(_ANY_ESTIMATE, value) is None:
        return ""
    try:
        number = Decimal(value)
    except (InvalidOperation, ValueError):
        return ""
    return format(number, "f")

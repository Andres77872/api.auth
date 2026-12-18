"""Word search shared by the admin list endpoints.

A search is split into words on whitespace and on the "·" dashboards put in labels such as
"Shop · Administrators". Every word must appear in at least one of the columns a list searches;
the comparison is case-insensitive because those columns use utf8mb4_unicode_ci. `%` and `_`
match themselves: they are escaped with MySQL's default LIKE escape character, the backslash.
"""

import re
from typing import List, Optional, Sequence, Tuple

# Bounds the LIKE predicates one search adds to a list query (one per word and column).
MAX_SEARCH_WORDS = 8
# Longest `search` the list endpoints accept (`Query(max_length=...)`).
MAX_SEARCH_LENGTH = 200

_WORD_SEPARATORS = re.compile(r"[\s·]+")


def search_words(search: Optional[str]) -> List[str]:
    """The distinct words of a search, lower-cased, at most ``MAX_SEARCH_WORDS``."""
    if not search:
        return []
    # lower(), not casefold(): casefold turns "ß" into "ss", which LIKE would not match.
    words = (word.lower() for word in _WORD_SEPARATORS.split(search) if word)
    return list(dict.fromkeys(words))[:MAX_SEARCH_WORDS]


def like_pattern(word: str) -> str:
    """A LIKE pattern matching ``word`` anywhere, with its wildcards taken literally."""
    escaped = word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def words_predicate(columns: Sequence[str], search: Optional[str]) -> Tuple[str, list]:
    """SQL requiring every word of ``search`` in one of ``columns``, and its parameters.

    ``columns`` are trusted SQL expressions, never user input. An empty search gives
    ``("", [])``; otherwise the SQL is parenthesized disjunctions joined with AND.
    """
    clauses: List[str] = []
    params: list = []
    for word in search_words(search):
        clauses.append("(" + " OR ".join(f"{column} LIKE %s" for column in columns) + ")")
        params.extend([like_pattern(word)] * len(columns))
    return " AND ".join(clauses), params

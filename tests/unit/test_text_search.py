"""text_search: the word search every admin list shares.

Words split on whitespace and the "·" of dashboard labels, each word must match one of the
searched columns, at most MAX_SEARCH_WORDS words count, and `%` / `_` match themselves.
"""

import pytest

from src.Util.text_search import MAX_SEARCH_WORDS, like_pattern, search_words, words_predicate

pytestmark = pytest.mark.unit


def test_words_split_on_spaces_and_label_dots_once_each():
    assert search_words("  Shop · ADMINISTRATORS\tshop ") == ["shop", "administrators"]
    assert search_words("Read-only") == ["read-only"]
    assert search_words(None) == []
    assert search_words("") == []
    assert search_words(" · ") == []


def test_words_keep_letters_that_case_folding_would_expand():
    # casefold() would turn "ß" into "ss", which LIKE does not match against "ß".
    assert search_words("Straße") == ["straße"]


def test_only_the_first_words_count():
    words = [f"w{index}" for index in range(MAX_SEARCH_WORDS + 4)]

    assert search_words(" ".join(words)) == words[:MAX_SEARCH_WORDS]


def test_like_patterns_match_wildcards_literally():
    assert like_pattern("a_b") == "%a\\_b%"
    assert like_pattern("100%") == "%100\\%%"
    assert like_pattern("c:\\x") == "%c:\\\\x%"
    assert like_pattern("shop") == "%shop%"


def test_every_word_must_match_one_of_the_columns():
    sql, params = words_predicate(("u.username", "u.email"), "Ana  example.com")

    assert sql == "(u.username LIKE %s OR u.email LIKE %s) AND (u.username LIKE %s OR u.email LIKE %s)"
    assert params == ["%ana%", "%ana%", "%example.com%", "%example.com%"]


def test_an_empty_search_adds_nothing():
    assert words_predicate(("u.username",), None) == ("", [])
    assert words_predicate(("u.username",), "  ") == ("", [])

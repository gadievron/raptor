"""Gems of a git, path or private-source block are not rubygems.org's."""

from __future__ import annotations

import pytest

from packages.sca.resolvers.bundler import literal_gemfile


@pytest.mark.parametrize("opening", [
    'git "https://example.com/x.git" do', "path 'vendor/x' do",
    "github 'a/b', branch: 'main' do", "source 'https://gems.example.com' do",
    "git('https://example.com/x.git') {",
])
def test_block_gems_are_named_and_not_asked_for(opening):
    end = "}" if opening.endswith("{") else "end"
    gemfile, skipped = literal_gemfile(
        f"gem 'before'\n{opening}\n  group :test do\n    gem 'inner'\n  end\n"
        f"  gem 'last'\n{end}\ngem 'after'\n")
    assert gemfile == (
        "source 'https://rubygems.org'\ngem 'before'\ngem 'after'\n")
    assert skipped == (opening, "gem 'inner'", "gem 'last'")


def test_public_source_and_group_blocks_stay():
    gemfile, skipped = literal_gemfile(
        'source "https://rubygems.org" do\n  gem "rack"\nend\n'
        "group :test do\n  gem 'rspec'\nend\n")
    assert "gem 'rack'\ngem 'rspec'\n" in gemfile and skipped == ()

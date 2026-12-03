"""Lifecycle regressions for the GitLab source-row cache."""

from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from threading import Event
from weakref import ref

from taintly import models


def test_completed_scan_does_not_retain_a_late_row_mask(monkeypatch):
    source = "job:\n  image: placeholder\n  script: make\n"
    started = Event()
    resume = Event()
    original_rows = models._gitlab_structural_rows
    make_masks = models._GitLabRowMasks
    masks = []

    def paused_rows(*args):
        started.set()
        assert resume.wait(5), "the scan was not closed before resuming"
        return original_rows(*args)

    def observe_masks(*args):
        value = make_masks(*args)
        masks.append(ref(value))
        return value

    monkeypatch.setattr(models, "_gitlab_structural_rows", paused_rows)
    monkeypatch.setattr(models, "_GitLabRowMasks", observe_masks)

    with ThreadPoolExecutor(max_workers=1) as executor:
        try:
            with models.scan_session():
                copied = copy_context()
                worker = executor.submit(
                    copied.run,
                    models._gitlab_row_masks,
                    source,
                    source.splitlines(),
                    mapping=True,
                    conditions=True,
                )
                assert started.wait(5), "the worker did not reach structural parsing"
        finally:
            resume.set()
        assert worker.result(timeout=5) == (frozenset({1}), frozenset())

    assert len(masks) == 1
    assert masks[0]() is None

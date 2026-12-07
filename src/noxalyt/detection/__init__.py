"""Detection layer: turns normalized events into alerts with evidence IDs.

Each rule lives in its own module and exposes a pure ``detect(events)``
function, so it can be tested and replayed without any running service.
"""

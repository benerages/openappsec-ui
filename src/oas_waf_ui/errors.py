"""Exceptions shared by the modules that change files."""

from __future__ import annotations


class ChangeRefused(ValueError):
    """A change is refused for a reason the user can act on; the text says why. The pages show it as
    such. Any other exception while a change is made is a fault of the program or of the system, and
    is logged and reported as an error. It is a ValueError, so code that checks input as before still
    catches it."""

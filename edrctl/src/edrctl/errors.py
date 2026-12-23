class EdrError(Exception):
    """Base error. The CLI prints the message and exits with code 2."""


class VerificationError(EdrError):
    """A bundle, signature, hash or audit chain failed verification."""


class PolicyError(EdrError):
    """A policy file is invalid or tries to override a locked setting."""


class WindowClosed(EdrError):
    """A bulk transfer was attempted outside its permitted transfer window."""

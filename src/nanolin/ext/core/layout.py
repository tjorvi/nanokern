"""Shared Linux EL0 virtual address layout constants."""
PAGE = 16384
STACK_TOP = 0x800000000000
STACK_SIZE = 128 * 1024  # Mapped at exec; the service grows it on demand.
STACK_LIMIT = 8 << 20    # The stack's reservation, as Linux's default RLIMIT_STACK.
VDSO = STACK_TOP - STACK_LIMIT - PAGE

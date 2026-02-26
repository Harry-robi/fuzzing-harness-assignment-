#!/usr/bin/env python3
"""
Task 2: Atheris Fuzzing Harness with Custom Mutation Operators
Pattern based on hello_world_fuzzer.py
Requires: pip install atheris
"""

import sys
import atheris
import random


# ============================================================================
# BUGGY PARSER (embedded)
# ============================================================================

def parse_record(data: bytes) -> int:
    """
    A deliberately buggy parser for an in-class fuzzing exercise.
    
    Record format (intended):
      MAGIC(2 bytes) = b"RC"
      LEN  (1 byte)  = payload length N (0..255)
      TYPE (1 byte)  = record type
      PAYLOAD (N bytes)
    """
    # BUG 1: assumes data has at least 4 bytes (may IndexError)
    if data[0:2] != b"RC":
        return 0

    length = data[2]          # 1 byte
    rtype  = data[3]          # 1 byte

    # BUG 2: assumes payload exists and length is sane
    payload = data[4:4 + length]

    # BUG 3: divide by zero if payload[0] == 0 OR payload empty (IndexError)
    score = 100 // payload[0]

    # BUG 4: unsafe decoding assumption (may UnicodeDecodeError)
    text = payload.decode("utf-8")

    # BUG 5: weird logic that can crash by indexing beyond end
    # For rtype == 3, expects payload to be at least 10 bytes
    if rtype == 3:
        score += payload[9]

    # BUG 6: pretend checksum: expects last byte exists (IndexError if empty)
    score ^= payload[-1]

    # "feature": if text contains a marker, assert (AssertionError)
    if "CRASH" in text:
        assert False, "Marker-triggered crash"

    return score


# ============================================================================
# CUSTOM MUTATION OPERATORS
# ============================================================================

def custom_mutator(data, max_size, seed):
    """
    Custom mutator that combines targeted bug-hunting mutations.
    This is called by Atheris to generate new test inputs.
    """
    random.seed(seed)
    
    # Choose mutation strategy based on probability
    strategy = random.randint(0, 100)
    
    if strategy < 10:
        # 10% - Very short inputs (BUG 1)
        return mutate_short_input(max_size)
    elif strategy < 20:
        # 10% - Zero in payload (BUG 3)
        return mutate_zero_payload(max_size)
    elif strategy < 30:
        # 10% - Empty payload (BUG 3, 6)
        return mutate_empty_payload(max_size)
    elif strategy < 40:
        # 10% - Length mismatch (BUG 2)
        return mutate_length_mismatch(max_size)
    elif strategy < 50:
        # 10% - Invalid UTF-8 (BUG 4)
        return mutate_invalid_utf8(max_size)
    elif strategy < 65:
        # 15% - rtype=3 with short payload (BUG 5)
        return mutate_rtype3_short(max_size)
    elif strategy < 75:
        # 10% - CRASH string (BUG 7)
        return mutate_crash_string(max_size)
    elif strategy < 90:
        # 15% - Valid-looking records
        return mutate_valid_record(max_size)
    else:
        # 10% - Let atheris do default mutations on existing data
        return data[:max_size]


def mutate_short_input(max_size):
    """Generate very short inputs to trigger BUG 1 (IndexError)"""
    choice = random.randint(0, 3)
    if choice == 0:
        return b"RC"  # Only 2 bytes - will fail on data[2]
    elif choice == 1:
        return b"RC\x05"  # Only 3 bytes - will fail on data[3]
    elif choice == 2:
        return b"R"  # Fails early
    else:
        return b""  # Empty


def mutate_zero_payload(max_size):
    """Create record with zero-byte payload to trigger BUG 3"""
    result = b"RC"
    length = random.randint(1, min(10, max_size - 4))
    result += bytes([length])
    result += bytes([random.randint(0, 5)])  # rtype
    # First byte is 0 - will cause division by zero!
    result += b"\x00" + bytes([random.randint(1, 255) for _ in range(length - 1)])
    return result[:max_size]


def mutate_empty_payload(max_size):
    """Create record with length=0 to trigger BUG 3 and BUG 6"""
    result = b"RC"
    result += b"\x00"  # length = 0
    result += bytes([random.randint(0, 5)])  # rtype
    return result


def mutate_length_mismatch(max_size):
    """Create record where declared length != actual payload (BUG 2)"""
    result = b"RC"
    declared_length = random.randint(10, min(100, max_size - 4))
    result += bytes([declared_length])
    result += bytes([random.randint(0, 5)])  # rtype
    # Actual payload is shorter than declared
    actual_length = random.randint(0, min(declared_length - 1, max_size - 4))
    result += bytes([random.randint(1, 255) for _ in range(actual_length)])
    return result[:max_size]


def mutate_invalid_utf8(max_size):
    """Create record with invalid UTF-8 to trigger BUG 4"""
    result = b"RC"
    length = random.randint(3, min(10, max_size - 4))
    result += bytes([length])
    result += bytes([random.randint(0, 5)])  # rtype
    # Invalid UTF-8 sequences
    invalid_patterns = [
        b"\xff\xfe\xfd",
        b"\x80\x81\x82",
        b"\xc0\x80",
        b"\xed\xa0\x80",
    ]
    payload = random.choice(invalid_patterns)
    # Pad to length
    while len(payload) < length:
        payload += bytes([random.randint(1, 255)])
    result += payload[:length]
    return result[:max_size]


def mutate_rtype3_short(max_size):
    """Create rtype=3 record with payload < 10 bytes to trigger BUG 5"""
    result = b"RC"
    length = random.randint(1, min(9, max_size - 4))  # Less than 10 bytes
    result += bytes([length])
    result += b"\x03"  # rtype = 3
    result += bytes([random.randint(1, 255) for _ in range(length)])
    return result[:max_size]


def mutate_crash_string(max_size):
    """Inject 'CRASH' string to trigger assertion (BUG 7)"""
    result = b"RC"
    extra_bytes = random.randint(0, min(5, max_size - 9))
    crash_payload = b"CRASH" + bytes([random.randint(1, 255) for _ in range(extra_bytes)])
    length = len(crash_payload)
    result += bytes([length])
    result += bytes([random.randint(0, 5)])  # rtype
    result += crash_payload
    return result[:max_size]


def mutate_valid_record(max_size):
    """Create a valid-looking record for normal path exploration"""
    result = b"RC"
    length = random.randint(1, min(20, max_size - 4))
    result += bytes([length])
    # Bias towards rtype=3 to find BUG 5
    rtype = random.choice([0, 1, 2, 3, 3, 3, 4, 5])
    result += bytes([rtype])
    # Generate payload with non-zero first byte
    payload = bytes([random.randint(1, 255) for _ in range(length)])
    result += payload
    return result[:max_size]


# ============================================================================
# ATHERIS FUZZING HARNESS - Same pattern as hello_world_fuzzer.py
# ============================================================================

def TestOneInput(data: bytes) -> None:
    """
    Fuzz target function.
    Atheris repeatedly calls this with arbitrary bytes.
    
    Pattern matches hello_world_fuzzer.py exactly.
    """
    # Simply call the parser
    # When it crashes, Atheris will save the input to a file
    result = parse_record(data)
    
    # Optional: Print when we find interesting bugs (like hello_world does)
    # This doesn't prevent the crash - Atheris still catches it
    # Uncomment below if you want to see crash messages:
    # print("PARSED:", repr(data), "RESULT:", result, flush=True)


def main() -> None:
    """
    Main entry point - EXACT same pattern as hello_world_fuzzer.py
    """
    # Setup Atheris with custom mutator
    atheris.Setup(sys.argv, TestOneInput, custom_mutator=custom_mutator)
    
    # Start fuzzing
    atheris.Fuzz()


if __name__ == "__main__":
    main()
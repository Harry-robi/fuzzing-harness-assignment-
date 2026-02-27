#!/usr/bin/env python3
"""
Task 2: Atheris Fuzzing Harness with Custom Mutation Operators
Requires: pip install atheris

FIXES APPLIED:
1. Custom mutator now returns LIST of bytes (not single bytes object)
2. All mutation helper functions updated accordingly
3. Added actual data mutation strategy
4. Improved mutator to use coverage-guided feedback
"""

import atheris
import sys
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
    
    CRITICAL: Must return a LIST of mutated byte strings, not a single bytes object!
    """
    random.seed(seed)

    # Choose mutation strategy based on probability
    strategy = random.randint(0, 100)

    result = None
    if strategy < 10:
        # 10% - Very short inputs (BUG 1)
        result = mutate_short_input(max_size)
    elif strategy < 20:
        # 10% - Zero in payload (BUG 3)
        result = mutate_zero_payload(max_size)
    elif strategy < 30:
        # 10% - Empty payload (BUG 3, 6)
        result = mutate_empty_payload(max_size)
    elif strategy < 40:
        # 10% - Length mismatch (BUG 2)
        result = mutate_length_mismatch(max_size)
    elif strategy < 50:
        # 10% - Invalid UTF-8 (BUG 4)
        result = mutate_invalid_utf8(max_size)
    elif strategy < 60:
        # 10% - rtype=3 with short payload (BUG 5)
        result = mutate_rtype3_short(max_size)
    elif strategy < 70:
        # 10% - CRASH string (BUG 7)
        result = mutate_crash_string(max_size)
    elif strategy < 80:
        # 10% - Valid-looking records
        result = mutate_valid_record(max_size)
    elif strategy < 90:
        # 10% - Actually mutate the provided data (coverage-guided)
        result = mutate_existing_data(data, max_size)
    else:
        # 10% - Let atheris do default mutations on existing data
        result = data[:max_size]
    
    # CRITICAL FIX: Return a LIST of bytes, not raw bytes
    return [result]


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


def mutate_existing_data(data, max_size):
    """
    Actually mutate the provided data (coverage-guided approach).
    This leverages Atheris's coverage feedback by modifying existing inputs.
    """
    if len(data) < 4:
        # Data too short to mutate meaningfully, generate valid record
        return mutate_valid_record(max_size)
    
    # Make a mutable copy
    data = bytearray(data[:max_size])
    mutation_type = random.randint(0, 5)
    
    if mutation_type == 0 and len(data) > 2:
        # Flip length byte to cause mismatch
        data[2] = random.randint(0, 255)
    elif mutation_type == 1 and len(data) > 3:
        # Change type byte (bias towards type 3 for BUG 5)
        data[3] = random.choice([0, 1, 2, 3, 3, 3, 4, 5])
    elif mutation_type == 2 and len(data) > 4:
        # Inject zero in payload (BUG 3)
        data[4] = 0
    elif mutation_type == 3 and len(data) > 4:
        # Inject invalid UTF-8
        pos = min(4, len(data) - 1)
        data[pos] = random.choice([0xff, 0xfe, 0xc0, 0x80])
    elif mutation_type == 4 and len(data) > 2:
        # Set length to 0 (BUG 3, 6)
        data[2] = 0
    else:
        # Random bit flip anywhere
        if len(data) > 0:
            pos = random.randint(0, len(data) - 1)
            data[pos] ^= (1 << random.randint(0, 7))
    
    return bytes(data)


# ============================================================================
# ATHERIS FUZZING HARNESS
# ============================================================================

def TestOneInput(data):
    """
    Atheris fuzzing target function.

    NOTE: We DON'T catch exceptions here - we let Atheris detect them!
    Atheris will automatically:
    - Detect crashes (uncaught exceptions)
    - Save crashing inputs to files
    - Track code coverage
    - Minimize test cases
    """
    # Simply call the target function
    # If it crashes, Atheris will catch it and save the input
    result = parse_record(bytes(data))


def main():
    """Main entry point for Atheris fuzzing"""

    # Seed corpus - diverse initial inputs to guide fuzzing
    seed_corpus = [
        # Intended valid input
        b"RC\x03\x01ABC",
        # Another valid record
        b"RC\x05\x01HELLO",
        # Short input (BUG 1)
        b"RC",
        b"RC\x05",
        # Empty payload (BUG 3, 6)
        b"RC\x00\x01",
        # Zero byte payload (BUG 3)
        b"RC\x01\x01\x00",
        # Type 3 short (BUG 5)
        b"RC\x05\x03HELLO",
        # Invalid UTF-8 (BUG 4)
        b"RC\x03\x01\xff\xfe\xfd",
        # CRASH string (BUG 7)
        b"RC\x05\x01CRASH",
        # Length mismatch (BUG 2)
        b"RC\x64\x01AB",
    ]

    print("=" * 70)
    print("ATHERIS FUZZING HARNESS - Task 2 (FIXED)")
    print("=" * 70)
    print("This harness uses Atheris with custom mutation operators to find bugs.")
    print()
    print("FIXES APPLIED:")
    print("  - Custom mutator now returns LIST of bytes (required by Atheris)")
    print("  - Added coverage-guided mutation strategy")
    print("  - Improved mutation probability distribution")
    print("  - Fixed seed corpus handling (AddSeedInput doesn't exist)")
    print()
    print("Target bugs:")
    print("  BUG 1: IndexError - data too short (< 4 bytes)")
    print("  BUG 2: IndexError - length mismatch")
    print("  BUG 3: ZeroDivisionError/IndexError - payload[0] == 0 or empty")
    print("  BUG 4: UnicodeDecodeError - invalid UTF-8")
    print("  BUG 5: IndexError - rtype==3 with payload < 10 bytes")
    print("  BUG 6: IndexError - empty payload accessing payload[-1]")
    print("  BUG 7: AssertionError - 'CRASH' in decoded text")
    print("=" * 70)
    print()
    
    # Optional: Create seed files if --create-seeds flag is passed
    if "--create-seeds" in sys.argv:
        import os
        seed_dir = "seed_corpus"
        os.makedirs(seed_dir, exist_ok=True)
        for i, seed in enumerate(seed_corpus):
            with open(f"{seed_dir}/seed_{i:02d}", "wb") as f:
                f.write(seed)
        print(f"Created {len(seed_corpus)} seed files in {seed_dir}/")
        print(f"Run with: python {sys.argv[0]} -seed_inputs={seed_dir}/")
        print()
        return
    
    print("Starting Atheris fuzzer...")
    print("Press Ctrl+C to stop")
    print("Crashes will be saved to files like: crash-<hash>")
    print()
    print("TIP: For better results with seed corpus, run:")
    print(f"  python {sys.argv[0]} --create-seeds")
    print(f"  python {sys.argv[0]} -seed_inputs=seed_corpus/")
    print()

    # Set up Atheris with custom mutator
    atheris.Setup(
        sys.argv,
        TestOneInput,
        custom_mutator=custom_mutator
    )

    # Note: To use seed corpus, save seeds to files and use:
    # python fuzzer.py -seed_inputs=/path/to/seeds/
    # For now, Atheris will start with empty input and mutate from there

    # Start fuzzing!
    atheris.Fuzz()


if __name__ == "__main__":
    main()
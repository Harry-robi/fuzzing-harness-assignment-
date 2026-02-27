#!/usr/bin/env python3
"""
Task 2: Custom Fuzzing Harness (Atheris-free version)
Works on macOS without compatibility issues

This version implements the same fuzzing logic without requiring Atheris.
"""

import sys
import random
import time
from collections import defaultdict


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
# CUSTOM MUTATION OPERATORS (same as Atheris version)
# ============================================================================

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
    """Actually mutate the provided data"""
    if len(data) < 4:
        return mutate_valid_record(max_size)
    
    data = bytearray(data[:max_size])
    mutation_type = random.randint(0, 5)
    
    if mutation_type == 0 and len(data) > 2:
        data[2] = random.randint(0, 255)
    elif mutation_type == 1 and len(data) > 3:
        data[3] = random.choice([0, 1, 2, 3, 3, 3, 4, 5])
    elif mutation_type == 2 and len(data) > 4:
        data[4] = 0
    elif mutation_type == 3 and len(data) > 4:
        pos = min(4, len(data) - 1)
        data[pos] = random.choice([0xff, 0xfe, 0xc0, 0x80])
    elif mutation_type == 4 and len(data) > 2:
        data[2] = 0
    else:
        if len(data) > 0:
            pos = random.randint(0, len(data) - 1)
            data[pos] ^= (1 << random.randint(0, 7))
    
    return bytes(data)


def generate_test_input(seed_corpus, max_size=1024):
    """Generate a test input using custom mutation strategies"""
    strategy = random.randint(0, 100)
    
    if strategy < 10:
        return mutate_short_input(max_size)
    elif strategy < 20:
        return mutate_zero_payload(max_size)
    elif strategy < 30:
        return mutate_empty_payload(max_size)
    elif strategy < 40:
        return mutate_length_mismatch(max_size)
    elif strategy < 50:
        return mutate_invalid_utf8(max_size)
    elif strategy < 60:
        return mutate_rtype3_short(max_size)
    elif strategy < 70:
        return mutate_crash_string(max_size)
    elif strategy < 80:
        return mutate_valid_record(max_size)
    elif strategy < 90 and seed_corpus:
        # Mutate from seed corpus
        seed = random.choice(seed_corpus)
        return mutate_existing_data(seed, max_size)
    else:
        return mutate_valid_record(max_size)


# ============================================================================
# FUZZING HARNESS
# ============================================================================

def save_crash(data, exception_type, exception_msg, crash_id):
    """Save crashing input to a file"""
    filename = f"crash-{exception_type.__name__}-{crash_id:04d}.bin"
    with open(filename, "wb") as f:
        f.write(data)
    return filename


def main():
    """Main fuzzing loop"""
    
    # Seed corpus
    seed_corpus = [
        b"RC\x03\x01ABC",
        b"RC\x05\x01HELLO",
        b"RC",
        b"RC\x05",
        b"RC\x00\x01",
        b"RC\x01\x01\x00",
        b"RC\x05\x03HELLO",
        b"RC\x03\x01\xff\xfe\xfd",
        b"RC\x05\x01CRASH",
        b"RC\x64\x01AB",
    ]
    
    print("=" * 70)
    print("CUSTOM FUZZING HARNESS - Task 2 (Standalone Version)")
    print("=" * 70)
    print("This is a standalone fuzzer that works without Atheris.")
    print("Uses the same custom mutation operators to find bugs.")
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
    print("Starting fuzzer...")
    print("Press Ctrl+C to stop")
    print()
    
    iterations = 0
    crashes = defaultdict(int)
    crash_id = 0
    start_time = time.time()
    
    try:
        while True:
            iterations += 1
            
            # Generate test input
            test_input = generate_test_input(seed_corpus)
            
            # Test the input
            try:
                result = parse_record(test_input)
            except Exception as e:
                exception_type = type(e)
                exception_name = exception_type.__name__
                
                # Track this crash type
                if crashes[exception_name] < 5:  # Save first 5 of each type
                    filename = save_crash(test_input, exception_type, str(e), crash_id)
                    print(f"[CRASH {crash_id:04d}] {exception_name}: {str(e)[:60]}")
                    print(f"  Saved to: {filename}")
                    print(f"  Input: {test_input[:50]!r}{'...' if len(test_input) > 50 else ''}")
                    print()
                    crash_id += 1
                
                crashes[exception_name] += 1
            
            # Status update every 10000 iterations
            if iterations % 10000 == 0:
                elapsed = time.time() - start_time
                rate = iterations / elapsed
                print(f"[STATUS] Iterations: {iterations:,} | Rate: {rate:.0f} exec/sec | Unique crashes: {len(crashes)}")
                if crashes:
                    print(f"  Crash types found: {dict(crashes)}")
                print()
    
    except KeyboardInterrupt:
        elapsed = time.time() - start_time
        print()
        print("=" * 70)
        print("FUZZING SUMMARY")
        print("=" * 70)
        print(f"Total iterations: {iterations:,}")
        print(f"Time elapsed: {elapsed:.1f} seconds")
        print(f"Average rate: {iterations/elapsed:.0f} executions/second")
        print(f"Unique crash types: {len(crashes)}")
        print()
        if crashes:
            print("Crashes found:")
            for crash_type, count in sorted(crashes.items()):
                print(f"  {crash_type}: {count:,} occurrences")
        else:
            print("No crashes found (this would be surprising!)")
        print("=" * 70)


if __name__ == "__main__":
    main()
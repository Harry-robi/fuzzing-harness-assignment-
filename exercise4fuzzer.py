#!/usr/bin/env python3
"""
Exercise 4: Length-Field Record Parser Fuzzer
Targets the parse_record() function with custom mutations
"""

import random
import time
from collections import defaultdict


# ============================================================================
# TARGET FUNCTION - Exercise 4
# ============================================================================

def parse_record(data: bytes) -> int:
    """
    Format:
      MAGIC(2) = b"RC"
      LEN(1) = payload length N
      TYPE(1) = record type
      PAYLOAD(N)
    
    BUGS:
    - Assumes data has at least 4 bytes
    - Assumes payload exists and payload[0] != 0
    - Doesn't validate declared length vs actual payload
    - max() and sum() fail on empty payloads
    """
    if data[0:2] != b"RC":
        return 0
    n = data[2]
    t = data[3]
    payload = data[4:4+n]
    # BUG: assumes payload exists and payload[0] != 0
    score = 100 // payload[0]
    if t == 1:
        return sum(payload)
    elif t == 2:
        return max(payload)
    return score


# ============================================================================
# CUSTOM MUTATION OPERATORS
# ============================================================================

def mutate_too_short(max_size):
    """Generate inputs that are too short"""
    choices = [
        b"",  # Empty
        b"R",  # 1 byte
        b"RC",  # 2 bytes - will crash on data[2]
        b"RC\x05",  # 3 bytes - will crash on data[3]
    ]
    return random.choice(choices)


def mutate_zero_payload_first_byte(max_size):
    """Create record with zero as first payload byte (divide by zero)"""
    result = b"RC"
    length = random.randint(1, min(10, max_size - 4))
    result += bytes([length])
    result += bytes([random.randint(0, 5)])  # type
    # First byte is 0 - will cause division by zero!
    result += b"\x00" + bytes([random.randint(1, 255) for _ in range(length - 1)])
    return result[:max_size]


def mutate_empty_payload(max_size):
    """Create record with length=0 (empty payload)"""
    result = b"RC"
    result += b"\x00"  # length = 0
    result += bytes([random.randint(0, 5)])  # type
    return result


def mutate_length_mismatch_short(max_size):
    """Declared length > actual payload"""
    result = b"RC"
    declared_length = random.randint(10, min(100, max_size - 4))
    result += bytes([declared_length])
    result += bytes([random.randint(0, 5)])  # type
    # Actual payload is shorter
    actual_length = random.randint(0, min(declared_length - 1, max_size - 4))
    result += bytes([random.randint(1, 255) for _ in range(actual_length)])
    return result[:max_size]


def mutate_type2_empty(max_size):
    """Type 2 with empty payload (max() will fail)"""
    result = b"RC"
    result += b"\x00"  # length = 0
    result += b"\x02"  # type = 2 (calls max())
    return result


def mutate_type1_empty(max_size):
    """Type 1 with empty payload (sum() might work but payload[0] will fail)"""
    result = b"RC"
    result += b"\x00"  # length = 0
    result += b"\x01"  # type = 1 (calls sum())
    return result


def mutate_wrong_magic(max_size):
    """Wrong magic bytes"""
    wrong_magics = [b"NO", b"XX", b"RX", b"CR", b"\x00\x00"]
    result = random.choice(wrong_magics)
    length = random.randint(1, 10)
    result += bytes([length])
    result += bytes([random.randint(0, 5)])
    result += bytes([random.randint(1, 255) for _ in range(length)])
    return result[:max_size]


def mutate_valid(max_size):
    """Generate valid records"""
    result = b"RC"
    length = random.randint(1, min(20, max_size - 4))
    result += bytes([length])
    rtype = random.randint(0, 5)
    result += bytes([rtype])
    # Generate payload with non-zero first byte
    payload = bytes([random.randint(1, 255) for _ in range(length)])
    result += payload
    return result[:max_size]


def mutate_existing(data, max_size):
    """Mutate existing data"""
    if len(data) < 4:
        return mutate_valid(max_size)
    
    data = bytearray(data[:max_size])
    mutation_type = random.randint(0, 6)
    
    if mutation_type == 0 and len(data) > 2:
        # Corrupt length field
        data[2] = random.randint(0, 255)
    elif mutation_type == 1 and len(data) > 3:
        # Corrupt type field
        data[3] = random.randint(0, 5)
    elif mutation_type == 2 and len(data) > 4:
        # Set first payload byte to zero
        data[4] = 0
    elif mutation_type == 3 and len(data) > 2:
        # Set length to 0
        data[2] = 0
    elif mutation_type == 4:
        # Truncate
        if len(data) > 0:
            data = data[:random.randint(0, len(data))]
    elif mutation_type == 5 and len(data) > 1:
        # Corrupt magic
        data[0] = random.randint(0, 255)
    else:
        # Random bit flip
        if len(data) > 0:
            pos = random.randint(0, len(data) - 1)
            data[pos] ^= (1 << random.randint(0, 7))
    
    return bytes(data)


def generate_test_input(seed_corpus, max_size=1024):
    """Generate a test input using custom mutation strategies"""
    strategy = random.randint(0, 100)
    
    if strategy < 15:
        return mutate_too_short(max_size)
    elif strategy < 30:
        return mutate_zero_payload_first_byte(max_size)
    elif strategy < 40:
        return mutate_empty_payload(max_size)
    elif strategy < 50:
        return mutate_length_mismatch_short(max_size)
    elif strategy < 55:
        return mutate_type2_empty(max_size)
    elif strategy < 60:
        return mutate_type1_empty(max_size)
    elif strategy < 70:
        return mutate_wrong_magic(max_size)
    elif strategy < 85:
        return mutate_valid(max_size)
    else:
        if seed_corpus:
            seed = random.choice(seed_corpus)
            return mutate_existing(seed, max_size)
        return mutate_valid(max_size)


# ============================================================================
# FUZZING HARNESS
# ============================================================================

def save_crash(data, exception_type, exception_msg, crash_id):
    """Save crashing input to a file"""
    filename = f"ex4_crash-{exception_type.__name__}-{crash_id:04d}.bin"
    with open(filename, "wb") as f:
        f.write(data)
    return filename


def main():
    """Main fuzzing loop"""
    
    # Seed corpus
    seed_corpus = [
        b"RC\x03\x01ABC",  # Valid
        b"RC",  # Too short
        b"RC\x01\x01\x00",  # Zero first byte
        b"RC\x00\x01",  # Empty payload
        b"RC\x00\x02",  # Empty payload, type 2
        b"RC\x64\x01AB",  # Length mismatch
        b"NO\x03\x01ABC",  # Wrong magic
    ]
    
    print("=" * 70)
    print("EXERCISE 4: LENGTH-FIELD RECORD PARSER FUZZER")
    print("=" * 70)
    print()
    print("Target function: parse_record(data: bytes) -> int")
    print("Expected format: MAGIC(2) + LEN(1) + TYPE(1) + PAYLOAD(LEN)")
    print()
    print("Target bugs:")
    print("  BUG 1: IndexError - assumes data has at least 4 bytes")
    print("  BUG 2: IndexError - assumes payload exists")
    print("  BUG 3: ZeroDivisionError - assumes payload[0] != 0")
    print("  BUG 4: IndexError - length mismatch (declared > actual)")
    print("  BUG 5: ValueError - max() on empty sequence (type 2)")
    print("=" * 70)
    print()
    print("Starting fuzzer...")
    print("Press Ctrl+C to stop")
    print()
    
    iterations = 0
    crashes = defaultdict(int)
    crash_id = 0
    start_time = time.time()
    last_status_time = start_time
    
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
                if crashes[exception_name] < 3:  # Save first 3 of each type
                    filename = save_crash(test_input, exception_type, str(e), crash_id)
                    print(f"[CRASH {crash_id:04d}] {exception_name}: {str(e)}")
                    print(f"  Saved to: {filename}")
                    print(f"  Input (hex): {test_input.hex()}")
                    print(f"  Input (repr): {test_input!r}")
                    print(f"  Length: {len(test_input)} bytes")
                    if len(test_input) >= 4:
                        print(f"  Header: magic={test_input[0:2]!r}, len={test_input[2]}, type={test_input[3]}")
                    print()
                    crash_id += 1
                
                crashes[exception_name] += 1
            
            # Status update every 5 seconds
            current_time = time.time()
            if current_time - last_status_time >= 5:
                elapsed = current_time - start_time
                rate = iterations / elapsed
                print(f"[STATUS] Iterations: {iterations:,} | Rate: {rate:.0f} exec/sec | Unique crashes: {len(crashes)}")
                if crashes:
                    print(f"  Crash types: {dict(crashes)}")
                print()
                last_status_time = current_time
    
    except KeyboardInterrupt:
        elapsed = time.time() - start_time
        print()
        print("=" * 70)
        print("EXERCISE 4 FUZZING SUMMARY")
        print("=" * 70)
        print(f"Total iterations: {iterations:,}")
        print(f"Time elapsed: {elapsed:.1f} seconds")
        print(f"Average rate: {iterations/elapsed:.0f} executions/second")
        print(f"Unique crash types found: {len(crashes)}")
        print()
        if crashes:
            print("Crashes found:")
            for crash_type, count in sorted(crashes.items()):
                print(f"  {crash_type}: {count:,} occurrences")
            print()
            print("Example crashing inputs saved to files:")
            print("  - Check files named: ex4_crash-*.bin")
        else:
            print("No crashes found")
        print("=" * 70)


if __name__ == "__main__":
    main()
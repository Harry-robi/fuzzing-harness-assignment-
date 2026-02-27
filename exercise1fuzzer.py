#!/usr/bin/env python3
"""
Exercise 1: Crash-First Parser Fuzzer
Targets the parse() function with custom mutations
"""

import random
import time
from collections import defaultdict


# ============================================================================
# TARGET FUNCTION - Exercise 1
# ============================================================================

def parse(data: bytes) -> int:
    """
    Intended format: b"OK" + LEN(1 byte) + VALUE(1 byte)
    
    BUGS:
    - Assumes data has at least 4 bytes
    - Assumes value (data[3]) is non-zero
    """
    if data[0:2] != b"OK":
        return 0
    length = data[2]
    value = data[3]
    # BUG: value could be 0
    return 100 // value


# ============================================================================
# CUSTOM MUTATION OPERATORS
# ============================================================================

def mutate_too_short(max_size):
    """Generate inputs that are too short"""
    choice = random.randint(0, 4)
    if choice == 0:
        return b""  # Empty
    elif choice == 1:
        return b"O"  # 1 byte
    elif choice == 2:
        return b"OK"  # 2 bytes - will crash on data[2]
    elif choice == 3:
        return b"OK\x01"  # 3 bytes - will crash on data[3]
    else:
        return b"X"  # Wrong magic


def mutate_zero_value(max_size):
    """Generate valid format but with zero value (divide by zero)"""
    length = random.randint(0, 255)
    return b"OK" + bytes([length]) + b"\x00"


def mutate_wrong_magic(max_size):
    """Generate inputs with wrong magic bytes"""
    wrong_magics = [b"NO", b"KO", b"XX", b"  ", b"\x00\x00"]
    magic = random.choice(wrong_magics)
    length = random.randint(0, 255)
    value = random.randint(0, 255)
    return magic + bytes([length, value])


def mutate_valid(max_size):
    """Generate valid inputs"""
    length = random.randint(0, 255)
    value = random.randint(1, 255)  # Non-zero
    return b"OK" + bytes([length, value])


def mutate_existing(data, max_size):
    """Mutate existing data"""
    if len(data) < 1:
        return mutate_valid(max_size)
    
    data = bytearray(data[:max_size])
    mutation_type = random.randint(0, 4)
    
    if mutation_type == 0 and len(data) > 0:
        # Truncate
        data = data[:random.randint(0, len(data))]
    elif mutation_type == 1 and len(data) > 3:
        # Set value to zero
        data[3] = 0
    elif mutation_type == 2 and len(data) > 1:
        # Corrupt magic
        data[0] = random.randint(0, 255)
    elif mutation_type == 3:
        # Random bit flip
        if len(data) > 0:
            pos = random.randint(0, len(data) - 1)
            data[pos] ^= (1 << random.randint(0, 7))
    else:
        # Add random bytes
        data += bytes([random.randint(0, 255)])
    
    return bytes(data)


def generate_test_input(seed_corpus, max_size=1024):
    """Generate a test input using custom mutation strategies"""
    strategy = random.randint(0, 100)
    
    if strategy < 25:
        return mutate_too_short(max_size)
    elif strategy < 50:
        return mutate_zero_value(max_size)
    elif strategy < 65:
        return mutate_wrong_magic(max_size)
    elif strategy < 80:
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
    filename = f"ex1_crash-{exception_type.__name__}-{crash_id:04d}.bin"
    with open(filename, "wb") as f:
        f.write(data)
    return filename


def main():
    """Main fuzzing loop"""
    
    # Seed corpus
    seed_corpus = [
        b"OK\x01\x05",  # Valid
        b"OK",  # Too short
        b"OK\x01",  # Too short
        b"OK\x01\x00",  # Zero value
        b"NO\x01\x05",  # Wrong magic
    ]
    
    print("=" * 70)
    print("EXERCISE 1: CRASH-FIRST PARSER FUZZER")
    print("=" * 70)
    print()
    print("Target function: parse(data: bytes) -> int")
    print("Expected format: b'OK' + LEN(1 byte) + VALUE(1 byte)")
    print()
    print("Target bugs:")
    print("  BUG 1: IndexError - assumes data has at least 4 bytes")
    print("  BUG 2: ZeroDivisionError - assumes value (data[3]) is non-zero")
    print("  BUG 3: Wrong behavior - returns 0 for invalid magic (not a crash)")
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
                result = parse(test_input)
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
        print("EXERCISE 1 FUZZING SUMMARY")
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
            print("  - Check files named: ex1_crash-*.bin")
        else:
            print("No crashes found")
        print("=" * 70)


if __name__ == "__main__":
    main()
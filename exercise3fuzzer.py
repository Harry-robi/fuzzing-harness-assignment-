#!/usr/bin/env python3
"""
Exercise 3: UTF-8 Decode + Hidden Assumptions Fuzzer
Targets the decode_and_tag() function with custom mutations
"""

import random
import time
from collections import defaultdict


# ============================================================================
# TARGET FUNCTION - Exercise 3
# ============================================================================

def decode_and_tag(data: bytes) -> str:
    """
    Intended: commands like "GET /" or "DEL /path"
    
    BUGS:
    - decode('utf-8') may throw UnicodeDecodeError
    - Doesn't handle control characters or null bytes
    - Doesn't normalize whitespace
    """
    text = data.decode('utf-8')  # BUG: may throw UnicodeDecodeError
    # Intended: commands like "GET /" or "DEL /path"
    if text.startswith('DEL '):
        return 'danger'
    if text.startswith('GET '):
        return 'safe'
    return 'unknown'


# ============================================================================
# CUSTOM MUTATION OPERATORS
# ============================================================================

def mutate_invalid_utf8(max_size):
    """Generate invalid UTF-8 sequences"""
    invalid_sequences = [
        b'\xff\xfe',  # Invalid start bytes
        b'\xc3',  # Incomplete sequence
        b'\x80\x81\x82',  # Continuation bytes without start
        b'\xc0\x80',  # Overlong encoding
        b'\xed\xa0\x80',  # UTF-16 surrogate
        b'\xfe\xff',  # BOM-like but invalid
        b'\xff',  # Single invalid byte
        b'\xc2',  # Incomplete 2-byte sequence
        b'\xe0\x80',  # Incomplete 3-byte sequence
        b'\xf0\x80\x80',  # Incomplete 4-byte sequence
    ]
    return random.choice(invalid_sequences)


def mutate_control_chars(max_size):
    """Generate inputs with control characters"""
    base_commands = [b'GET /', b'DEL /secret', b'POST /data']
    base = random.choice(base_commands)
    
    control_chars = [
        b'\x00',  # Null byte
        b'\x01',  # SOH
        b'\x08',  # Backspace
        b'\x0b',  # Vertical tab
        b'\x0c',  # Form feed
        b'\x1b',  # Escape
        b'\x7f',  # DEL
    ]
    
    control = random.choice(control_chars)
    
    # Insert control char at various positions
    insertion_type = random.randint(0, 3)
    if insertion_type == 0:
        return control + base  # Before
    elif insertion_type == 1:
        return base + control  # After
    elif insertion_type == 2:
        pos = len(base) // 2
        return base[:pos] + control + base[pos:]  # Middle
    else:
        return b'GET ' + control + b'DEL /secret'  # Hiding DEL after GET


def mutate_whitespace_tricks(max_size):
    """Generate inputs with tricky whitespace"""
    whitespace_variants = [
        b'\nDEL /important',  # Newline before DEL
        b'\rDEL /important',  # Carriage return before DEL
        b'\tDEL /important',  # Tab before DEL
        b' DEL /important',  # Extra space
        b'  GET /data',  # Multiple spaces
        b'GET\x00DEL /secret',  # Null byte between commands
        b'DEL\n/file',  # Newline in middle of command
        b'GET /\r\nDEL /secret',  # HTTP-style line break
        b'DEL\x20/file',  # Space as hex
    ]
    return random.choice(whitespace_variants)


def mutate_valid_commands(max_size):
    """Generate valid commands"""
    commands = [
        b'GET /',
        b'GET /index.html',
        b'DEL /file',
        b'DEL /important/secret',
        b'POST /data',
        b'PUT /resource',
    ]
    return random.choice(commands)


def mutate_mixed_valid_invalid(max_size):
    """Mix valid UTF-8 with invalid bytes"""
    valid_part = random.choice([b'GET /', b'DEL /file', b'POST /'])
    invalid_part = random.choice([b'\xff', b'\xfe', b'\xc0\x80'])
    
    if random.random() < 0.5:
        return valid_part + invalid_part
    else:
        return invalid_part + valid_part


def mutate_existing(data, max_size):
    """Mutate existing data"""
    if not data or len(data) == 0:
        return mutate_valid_commands(max_size)
    
    data = bytearray(data[:max_size])
    mutation_type = random.randint(0, 5)
    
    if mutation_type == 0:
        # Insert invalid UTF-8 byte
        if len(data) > 0:
            pos = random.randint(0, len(data))
            data.insert(pos, random.choice([0xff, 0xfe, 0xc0, 0x80]))
    elif mutation_type == 1:
        # Insert control character
        if len(data) > 0:
            pos = random.randint(0, len(data))
            data.insert(pos, random.choice([0x00, 0x01, 0x0a, 0x0d, 0x1b]))
    elif mutation_type == 2:
        # Corrupt a byte
        if len(data) > 0:
            pos = random.randint(0, len(data) - 1)
            data[pos] = random.randint(0, 255)
    elif mutation_type == 3:
        # Add prefix
        prefix = random.choice([b'\n', b'\r', b'\t', b' ', b'\x00'])
        data = bytearray(prefix) + data
    elif mutation_type == 4:
        # Truncate to create incomplete UTF-8
        if len(data) > 1:
            data = data[:random.randint(1, len(data) - 1)]
    else:
        # Random bit flip
        if len(data) > 0:
            pos = random.randint(0, len(data) - 1)
            data[pos] ^= (1 << random.randint(0, 7))
    
    return bytes(data)


def generate_test_input(seed_corpus, max_size=1024):
    """Generate a test input using custom mutation strategies"""
    strategy = random.randint(0, 100)
    
    if strategy < 25:
        return mutate_invalid_utf8(max_size)
    elif strategy < 45:
        return mutate_control_chars(max_size)
    elif strategy < 60:
        return mutate_whitespace_tricks(max_size)
    elif strategy < 70:
        return mutate_valid_commands(max_size)
    elif strategy < 80:
        return mutate_mixed_valid_invalid(max_size)
    else:
        if seed_corpus:
            seed = random.choice(seed_corpus)
            return mutate_existing(seed, max_size)
        return mutate_valid_commands(max_size)


# ============================================================================
# FUZZING HARNESS
# ============================================================================

def save_crash(data, exception_type, exception_msg, crash_id):
    """Save crashing input to a file"""
    filename = f"ex3_crash-{exception_type.__name__}-{crash_id:04d}.bin"
    with open(filename, "wb") as f:
        f.write(data)
    return filename


def save_suspicious(data, result, suspicion_id):
    """Save suspicious behavior (not crash but unexpected)"""
    filename = f"ex3_suspicious-{suspicion_id:04d}.bin"
    with open(filename, "wb") as f:
        f.write(data)
    return filename


def main():
    """Main fuzzing loop"""
    
    # Seed corpus
    seed_corpus = [
        b'GET /',
        b'DEL /file',
        b'\xff\xfe',
        b'\nDEL /important',
        b'GET \x00DEL /secret',
        b'\xc3',
    ]
    
    print("=" * 70)
    print("EXERCISE 3: UTF-8 DECODE + HIDDEN ASSUMPTIONS FUZZER")
    print("=" * 70)
    print()
    print("Target function: decode_and_tag(data: bytes) -> str")
    print("Expected format: 'GET /' or 'DEL /path' commands")
    print()
    print("Target bugs:")
    print("  BUG 1: UnicodeDecodeError - invalid UTF-8 sequences")
    print("  BUG 2: Hidden behavior - control chars/null bytes bypass checks")
    print("  BUG 3: Whitespace tricks - leading whitespace hides commands")
    print("=" * 70)
    print()
    print("Starting fuzzer...")
    print("Press Ctrl+C to stop")
    print()
    
    iterations = 0
    crashes = defaultdict(int)
    suspicious_behaviors = defaultdict(int)
    crash_id = 0
    suspicion_id = 0
    start_time = time.time()
    last_status_time = start_time
    
    try:
        while True:
            iterations += 1
            
            # Generate test input
            test_input = generate_test_input(seed_corpus)
            
            # Test the input
            try:
                result = decode_and_tag(test_input)
                
                # Check for suspicious behavior
                # If input contains "DEL" but result is not "danger", that's suspicious
                if b'DEL ' in test_input and result != 'danger':
                    behavior = f"DEL_bypassed_as_{result}"
                    if suspicious_behaviors[behavior] < 3:
                        filename = save_suspicious(test_input, result, suspicion_id)
                        print(f"[SUSPICIOUS {suspicion_id:04d}] DEL command bypassed!")
                        print(f"  Result: '{result}' (expected 'danger')")
                        print(f"  Saved to: {filename}")
                        print(f"  Input (hex): {test_input.hex()}")
                        print(f"  Input (repr): {test_input!r}")
                        try:
                            decoded = test_input.decode('utf-8', errors='replace')
                            print(f"  Decoded: {decoded!r}")
                        except:
                            pass
                        print()
                        suspicion_id += 1
                    suspicious_behaviors[behavior] += 1
                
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
                    print()
                    crash_id += 1
                
                crashes[exception_name] += 1
            
            # Status update every 5 seconds
            current_time = time.time()
            if current_time - last_status_time >= 5:
                elapsed = current_time - start_time
                rate = iterations / elapsed
                print(f"[STATUS] Iterations: {iterations:,} | Rate: {rate:.0f} exec/sec")
                print(f"  Crashes: {len(crashes)} types, Suspicious: {len(suspicious_behaviors)} types")
                if crashes:
                    print(f"  Crash types: {dict(crashes)}")
                if suspicious_behaviors:
                    print(f"  Suspicious: {dict(suspicious_behaviors)}")
                print()
                last_status_time = current_time
    
    except KeyboardInterrupt:
        elapsed = time.time() - start_time
        print()
        print("=" * 70)
        print("EXERCISE 3 FUZZING SUMMARY")
        print("=" * 70)
        print(f"Total iterations: {iterations:,}")
        print(f"Time elapsed: {elapsed:.1f} seconds")
        print(f"Average rate: {iterations/elapsed:.0f} executions/second")
        print(f"Unique crash types found: {len(crashes)}")
        print(f"Suspicious behaviors found: {len(suspicious_behaviors)}")
        print()
        if crashes:
            print("Crashes found:")
            for crash_type, count in sorted(crashes.items()):
                print(f"  {crash_type}: {count:,} occurrences")
        if suspicious_behaviors:
            print("\nSuspicious behaviors found:")
            for behavior, count in sorted(suspicious_behaviors.items()):
                print(f"  {behavior}: {count:,} occurrences")
        print()
        print("Files saved:")
        print("  - Crashes: ex3_crash-*.bin")
        print("  - Suspicious: ex3_suspicious-*.bin")
        print("=" * 70)


if __name__ == "__main__":
    main()
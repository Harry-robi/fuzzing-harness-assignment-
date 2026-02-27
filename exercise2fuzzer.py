#!/usr/bin/env python3
"""
Exercise 2: The "split" Trap Fuzzer
Targets the parse_kv() function with custom mutations
"""

import random
import time
from collections import defaultdict


# ============================================================================
# TARGET FUNCTION - Exercise 2
# ============================================================================

def parse_kv(line: str):
    """
    Intended input: "key=value" (single '=')
    
    BUGS:
    - split('=') fails if 0 or >1 '='
    - int(value) fails if value is not a valid integer
    """
    key, value = line.split('=')  # BUG: fails if 0 or >1 '='
    return key.strip(), int(value)


# ============================================================================
# CUSTOM MUTATION OPERATORS
# ============================================================================

def mutate_no_equals(max_size):
    """Generate inputs with no '=' sign"""
    choices = [
        "keyvalue",
        "justtext",
        "key:value",
        "key-value",
        "key value",
        "",
        "    ",
    ]
    return random.choice(choices)


def mutate_multiple_equals(max_size):
    """Generate inputs with multiple '=' signs"""
    choices = [
        "key=value=extra",
        "a=b=c=d",
        "url=http://example.com?a=1&b=2",
        "math=2+2=4",
        "key==value",
        "===",
    ]
    return random.choice(choices)


def mutate_invalid_int(max_size):
    """Generate inputs with non-integer values"""
    key = random.choice(["key", "count", "value", "num"])
    invalid_values = [
        "abc",
        "3.14",
        "0x10",
        "12.5",
        "hello123",
        "123abc",
        "1e5",
        "infinity",
        "NaN",
    ]
    value = random.choice(invalid_values)
    return f"{key}={value}"


def mutate_edge_cases(max_size):
    """Generate edge case inputs"""
    choices = [
        "=value",  # Empty key
        "key=",  # Empty value
        "=",  # Just equals
        " = ",  # Just equals with spaces
        "key= ",  # Value is just space
        " =value",  # Key is just space
        "\n=\n",  # With newlines
        "key=\x00",  # Null byte
    ]
    return random.choice(choices)


def mutate_valid(max_size):
    """Generate valid inputs"""
    key = random.choice(["key", "count", "value", "num", "id", "age"])
    value = random.randint(-1000, 1000)
    spacing = random.choice(["", " ", "  "])
    return f"{spacing}{key}{spacing}={spacing}{value}{spacing}"


def mutate_existing(data, max_size):
    """Mutate existing data"""
    if not data:
        return mutate_valid(max_size)
    
    mutation_type = random.randint(0, 5)
    
    if mutation_type == 0:
        # Remove '=' signs
        return data.replace('=', '')
    elif mutation_type == 1:
        # Add extra '=' signs
        return data.replace('=', '==')
    elif mutation_type == 2:
        # Corrupt the value part
        if '=' in data:
            parts = data.split('=', 1)
            return parts[0] + '=' + 'corrupted'
    elif mutation_type == 3:
        # Add random characters
        pos = random.randint(0, len(data))
        char = random.choice(['x', '=', ' ', '\n', '\x00'])
        return data[:pos] + char + data[pos:]
    elif mutation_type == 4:
        # Truncate
        if len(data) > 0:
            return data[:random.randint(0, len(data))]
    else:
        # Random character replacement
        if len(data) > 0:
            data_list = list(data)
            pos = random.randint(0, len(data_list) - 1)
            data_list[pos] = random.choice(['=', 'x', ' ', '0'])
            return ''.join(data_list)
    
    return data


def generate_test_input(seed_corpus, max_size=1024):
    """Generate a test input using custom mutation strategies"""
    strategy = random.randint(0, 100)
    
    if strategy < 20:
        return mutate_no_equals(max_size)
    elif strategy < 40:
        return mutate_multiple_equals(max_size)
    elif strategy < 60:
        return mutate_invalid_int(max_size)
    elif strategy < 75:
        return mutate_edge_cases(max_size)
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
    filename = f"ex2_crash-{exception_type.__name__}-{crash_id:04d}.txt"
    with open(filename, "w") as f:
        f.write(data)
    return filename


def main():
    """Main fuzzing loop"""
    
    # Seed corpus
    seed_corpus = [
        "key=42",
        "key=value",
        "keyvalue",
        "key=3.14",
        "a=b=c",
        "=value",
        "key=",
        "url=http://example.com?a=1",
    ]
    
    print("=" * 70)
    print("EXERCISE 2: THE 'SPLIT' TRAP FUZZER")
    print("=" * 70)
    print()
    print("Target function: parse_kv(line: str)")
    print("Expected format: 'key=value' (single '=')")
    print()
    print("Target bugs:")
    print("  BUG 1: ValueError - split fails if 0 or >1 '=' signs")
    print("  BUG 2: ValueError - int() fails if value is not valid integer")
    print("  BUG 3: Wrong behavior - doesn't validate key/value properly")
    print("=" * 70)
    print()
    print("Starting fuzzer...")
    print("Press Ctrl+C to stop")
    print()
    
    iterations = 0
    crashes = defaultdict(int)
    crash_details = defaultdict(list)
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
                result = parse_kv(test_input)
            except Exception as e:
                exception_type = type(e)
                exception_name = exception_type.__name__
                error_msg = str(e)
                
                # Categorize the error
                if "not enough values to unpack" in error_msg or "too many values to unpack" in error_msg:
                    category = f"{exception_name} (split)"
                elif "invalid literal for int()" in error_msg:
                    category = f"{exception_name} (int)"
                else:
                    category = exception_name
                
                # Track this crash type
                if len(crash_details[category]) < 3:  # Save first 3 of each category
                    filename = save_crash(test_input, exception_type, error_msg, crash_id)
                    print(f"[CRASH {crash_id:04d}] {category}")
                    print(f"  Error: {error_msg}")
                    print(f"  Saved to: {filename}")
                    print(f"  Input: {test_input!r}")
                    print()
                    crash_details[category].append(test_input)
                    crash_id += 1
                
                crashes[category] += 1
            
            # Status update every 5 seconds
            current_time = time.time()
            if current_time - last_status_time >= 5:
                elapsed = current_time - start_time
                rate = iterations / elapsed
                print(f"[STATUS] Iterations: {iterations:,} | Rate: {rate:.0f} exec/sec | Unique crashes: {len(crashes)}")
                if crashes:
                    print(f"  Crash categories: {dict(crashes)}")
                print()
                last_status_time = current_time
    
    except KeyboardInterrupt:
        elapsed = time.time() - start_time
        print()
        print("=" * 70)
        print("EXERCISE 2 FUZZING SUMMARY")
        print("=" * 70)
        print(f"Total iterations: {iterations:,}")
        print(f"Time elapsed: {elapsed:.1f} seconds")
        print(f"Average rate: {iterations/elapsed:.0f} executions/second")
        print(f"Unique crash categories found: {len(crashes)}")
        print()
        if crashes:
            print("Crashes found:")
            for crash_type, count in sorted(crashes.items()):
                print(f"  {crash_type}: {count:,} occurrences")
            print()
            print("Example crashing inputs saved to files:")
            print("  - Check files named: ex2_crash-*.txt")
        else:
            print("No crashes found")
        print("=" * 70)


if __name__ == "__main__":
    main()
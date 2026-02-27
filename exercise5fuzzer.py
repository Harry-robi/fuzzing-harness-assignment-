#!/usr/bin/env python3
"""
Exercise 5: Mini State Machine Fuzzer
Targets the MiniSession class with sequence-based fuzzing
"""

import random
import time
from collections import defaultdict


# ============================================================================
# TARGET CLASS - Exercise 5
# ============================================================================

class MiniSession:
    """
    Mini banking session with security bugs.
    
    BUGS:
    - AUTH accepts any pin containing '0'
    - WITHDRAW doesn't check authentication
    - DEPOSIT allows negative amounts
    """
    def __init__(self):
        self.authed = False
        self.balance = 0
    
    def handle(self, msg: str) -> str:
        # Commands:
        # AUTH <pin>
        # DEPOSIT <amount>
        # WITHDRAW <amount>
        if msg.startswith('AUTH '):
            pin = msg.split(' ')[1]
            # BUG: accepts any pin containing '0'
            self.authed = ('0' in pin)
            return 'OK'
        if msg.startswith('WITHDRAW '):
            amt = int(msg.split(' ')[1])
            # BUG: missing auth check
            self.balance -= amt
            return 'OK'
        if msg.startswith('DEPOSIT '):
            amt = int(msg.split(' ')[1])
            # BUG: negative deposit allowed
            self.balance += amt
            return 'OK'
        return 'ERR'


# ============================================================================
# COMMAND GENERATION
# ============================================================================

def generate_auth_command():
    """Generate AUTH commands"""
    # Mix of valid/invalid PINs
    pins = [
        '1234',  # No 0 - should fail
        '0000',  # Has 0 - will pass
        '5678',  # No 0 - should fail
        '1024',  # Has 0 - will pass
        '9999',  # No 0 - should fail
        '102938',  # Has 0 - will pass
        '',  # Empty
        'abcd',  # Non-numeric
        '0',  # Just 0 - will pass
    ]
    pin = random.choice(pins)
    return f'AUTH {pin}'


def generate_withdraw_command():
    """Generate WITHDRAW commands"""
    amounts = [100, 500, 1000, -100, 0, 99999, 1]
    amount = random.choice(amounts)
    return f'WITHDRAW {amount}'


def generate_deposit_command():
    """Generate DEPOSIT commands"""
    amounts = [100, 500, 1000, -100, -500, -1000, 0, 1]
    amount = random.choice(amounts)
    return f'DEPOSIT {amount}'


def generate_random_command():
    """Generate random command"""
    commands = [
        generate_auth_command,
        generate_withdraw_command,
        generate_deposit_command,
        lambda: 'INVALID',
        lambda: 'GET /data',
        lambda: '',
    ]
    return random.choice(commands)()


def generate_attack_sequence():
    """Generate specific attack sequences"""
    attacks = [
        # Attack 1: Withdraw without auth
        ['WITHDRAW 1000', 'WITHDRAW 500'],
        
        # Attack 2: Negative deposit to drain funds
        ['DEPOSIT -5000', 'WITHDRAW 3000'],
        
        # Attack 3: Bad auth but still withdraw
        ['AUTH 1234', 'WITHDRAW 1000'],  # 1234 has no 0, auth fails
        
        # Attack 4: Multiple negative deposits
        ['DEPOSIT -1000', 'DEPOSIT -2000', 'DEPOSIT -3000'],
        
        # Attack 5: Withdraw more than exists
        ['WITHDRAW 999999'],
        
        # Attack 6: Mixed operations, no auth
        ['DEPOSIT 100', 'WITHDRAW 200', 'WITHDRAW 300'],
        
        # Attack 7: Auth with wrong PIN, then operations
        ['AUTH 9999', 'WITHDRAW 1000', 'DEPOSIT 500'],
        
        # Attack 8: Good auth, then exploit negative deposit
        ['AUTH 0000', 'DEPOSIT -10000', 'WITHDRAW 5000'],
    ]
    return random.choice(attacks)


# ============================================================================
# FUZZING HARNESS
# ============================================================================

def save_vulnerability(sequence, issue_type, vuln_id):
    """Save vulnerable sequence to a file"""
    filename = f"ex5_vuln-{issue_type}-{vuln_id:04d}.txt"
    with open(filename, "w") as f:
        f.write(f"Vulnerability: {issue_type}\n")
        f.write(f"Command sequence:\n")
        for i, cmd in enumerate(sequence, 1):
            f.write(f"  {i}. {cmd}\n")
    return filename


def check_vulnerabilities(session, sequence):
    """Check for security vulnerabilities"""
    vulnerabilities = []
    
    # Check if balance went negative from initial 0
    if session.balance < 0:
        vulnerabilities.append(("NEGATIVE_BALANCE", f"Balance is {session.balance}"))
    
    # Check if unauthorized withdrawals occurred
    # If not authed but balance decreased, that's a problem
    if not session.authed and session.balance < 0:
        vulnerabilities.append(("UNAUTH_WITHDRAWAL", f"Withdrew without auth, balance={session.balance}"))
    
    # Check if we gained money without proper deposits
    if session.balance > 1000:  # Arbitrary threshold
        has_large_deposit = any('DEPOSIT' in cmd and int(cmd.split()[1]) > 500 for cmd in sequence if 'DEPOSIT' in cmd)
        if not has_large_deposit:
            vulnerabilities.append(("UNEXPECTED_BALANCE", f"Balance is {session.balance} without large deposit"))
    
    return vulnerabilities


def main():
    """Main fuzzing loop"""
    
    print("=" * 70)
    print("EXERCISE 5: MINI STATE MACHINE FUZZER")
    print("=" * 70)
    print()
    print("Target: MiniSession class with commands AUTH, DEPOSIT, WITHDRAW")
    print()
    print("Target bugs:")
    print("  BUG 1: AUTH accepts any PIN containing '0'")
    print("  BUG 2: WITHDRAW doesn't check authentication")
    print("  BUG 3: DEPOSIT allows negative amounts")
    print()
    print("Fuzzing strategy:")
    print("  - Generate random command sequences (2-6 commands)")
    print("  - Use pre-defined attack sequences")
    print("  - Check for security violations after each sequence")
    print("=" * 70)
    print()
    print("Starting fuzzer...")
    print("Press Ctrl+C to stop")
    print()
    
    iterations = 0
    vulnerabilities_found = defaultdict(int)
    vuln_id = 0
    start_time = time.time()
    last_status_time = start_time
    
    try:
        while True:
            iterations += 1
            
            # Generate command sequence
            if random.random() < 0.3:
                # Use pre-defined attack sequence
                sequence = generate_attack_sequence()
            else:
                # Generate random sequence
                seq_length = random.randint(2, 6)
                sequence = [generate_random_command() for _ in range(seq_length)]
            
            # Execute sequence
            session = MiniSession()
            try:
                for cmd in sequence:
                    result = session.handle(cmd)
                
                # Check for vulnerabilities
                vulns = check_vulnerabilities(session, sequence)
                
                for vuln_type, vuln_desc in vulns:
                    if vulnerabilities_found[vuln_type] < 3:  # Save first 3 of each type
                        filename = save_vulnerability(sequence, vuln_type, vuln_id)
                        print(f"[VULNERABILITY {vuln_id:04d}] {vuln_type}")
                        print(f"  Description: {vuln_desc}")
                        print(f"  Saved to: {filename}")
                        print(f"  Sequence:")
                        for i, cmd in enumerate(sequence, 1):
                            print(f"    {i}. {cmd}")
                        print(f"  Final state: authed={session.authed}, balance={session.balance}")
                        print()
                        vuln_id += 1
                    
                    vulnerabilities_found[vuln_type] += 1
            
            except Exception as e:
                # Some commands might fail (e.g., ValueError on int())
                # We can track these too if interesting
                pass
            
            # Status update every 5 seconds
            current_time = time.time()
            if current_time - last_status_time >= 5:
                elapsed = current_time - start_time
                rate = iterations / elapsed
                print(f"[STATUS] Iterations: {iterations:,} | Rate: {rate:.0f} seq/sec | Vulnerabilities: {len(vulnerabilities_found)}")
                if vulnerabilities_found:
                    print(f"  Vulnerability types: {dict(vulnerabilities_found)}")
                print()
                last_status_time = current_time
    
    except KeyboardInterrupt:
        elapsed = time.time() - start_time
        print()
        print("=" * 70)
        print("EXERCISE 5 FUZZING SUMMARY")
        print("=" * 70)
        print(f"Total iterations: {iterations:,}")
        print(f"Time elapsed: {elapsed:.1f} seconds")
        print(f"Average rate: {iterations/elapsed:.0f} sequences/second")
        print(f"Unique vulnerability types found: {len(vulnerabilities_found)}")
        print()
        if vulnerabilities_found:
            print("Vulnerabilities found:")
            for vuln_type, count in sorted(vulnerabilities_found.items()):
                print(f"  {vuln_type}: {count:,} occurrences")
            print()
            print("Example vulnerable sequences saved to files:")
            print("  - Check files named: ex5_vuln-*.txt")
            print()
            print("Key findings:")
            print("  1. WITHDRAW commands work WITHOUT authentication")
            print("  2. DEPOSIT accepts NEGATIVE amounts (drains balance)")
            print("  3. AUTH accepts any PIN containing digit '0'")
        else:
            print("No vulnerabilities found")
        print("=" * 70)


if __name__ == "__main__":
    main()
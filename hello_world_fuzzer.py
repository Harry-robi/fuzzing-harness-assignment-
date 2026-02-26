import sys
import atheris

def TestOneInput(data: bytes) -> None:
    """
    Fuzz target function.
    Atheris repeatedly calls this with arbitrary bytes.
    To run this install atheris (pip install atheris) 
    """
    try:
        s = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        # Ignore inputs that aren't valid UTF-8
        return

    # Intentional "crash conditions" for demonstration
    if s == "hello world" or len(s) > 5:
        print("CRASH INPUT:", repr(s), flush=True)
        raise RuntimeError("Crash found!")

def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()

if __name__ == "__main__":
    main()
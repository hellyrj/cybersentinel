"""Allow execution with python -m cybersentinel.red_team."""

from cybersentinel.red_team.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
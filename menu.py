# menu.py
import os
import importlib
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from ascii_ui import show_banner
from reporting import reports_dir

console = Console()

def show_menu():
    show_banner()

    table = Table(title="Main Menu", title_style="bold cyan", show_header=False)
    table.add_column("Option", justify="center", style="bold white")
    table.add_column("Description", style="bright_white")

    options = [
        ("1", "Scan local network for devices"),
        ("2", "Detect fake Wi-Fi networks"),
        ("3", "Run a port scanner"),
        ("4", "Subdomain & certificate lookup"),
        ("5", "Check public IP info"),
        ("6", "Run internet speed test"),
        ("7", "Ping monitor"),
        ("8", "View saved scan reports"),
        ("0", "Exit LanWebScanner Reloaded")
    ]

    for key, desc in options:
        table.add_row(key, desc)

    console.print(table)
    console.print(Panel.fit("Enter your choice (0–8): ", style="bold cyan"))
    return console.input("[bold yellow]> [/bold yellow]").strip()

def run_tool(func, name):
    try:
        result = func()
        if result is not None:
            return result
    except Exception as e:
        console.print(f"[bold red]Error running {name}:[/bold red] {e}")

def load_net_tools():
    try:
        from modules import net_tools
        return net_tools
    except Exception as e:
        console.print(f"[bold red]Could not load network tools:[/bold red] {e}")
        return None

def try_import_and_run(module_name):
    try:
        mod = importlib.import_module(f"modules.{module_name}")
        if hasattr(mod, "main"):
            mod.main()
        else:
            console.print(f"[red]Module '{module_name}' has no main() function.[/red]")
    except Exception as e:
        console.print(f"[bold red]Error running module '{module_name}':[/bold red] {e}")

def main():
    while True:
        choice = show_menu()

        if choice == "1":
            try_import_and_run("lan_scanner")
        elif choice == "2":
            try_import_and_run("wifi_fake_detector")
        elif choice == "3":
            nt = load_net_tools()
            if nt is not None:
                run_tool(nt.port_scan, "port scanner")
        elif choice == "4":
            try_import_and_run("crt_lookup")
        elif choice == "5":
            nt = load_net_tools()
            if nt is not None:
                run_tool(nt.get_public_ip, "public IP info")
        elif choice == "6":
            nt = load_net_tools()
            if nt is not None:
                run_tool(nt.speed_test, "speed test")
        elif choice == "7":
            nt = load_net_tools()
            if nt is not None:
                run_tool(nt.ping_monitor, "ping monitor")
        elif choice == "8":
            console.print("[green]Opening saved scan reports folder...[/green]")
            reports_path = reports_dir()
            os.startfile(reports_path) if os.name == 'nt' else os.system(f"xdg-open {reports_path}")
        elif choice == "0":
            console.print("\n[bold cyan]Exiting LanWebScanner Reloaded...[/bold cyan]")
            break
        else:
            console.print("[red]Invalid choice! Try again.[/red]")

        console.print("\nPress Enter to return to the menu...")
        input()

if __name__ == "__main__":
    main()

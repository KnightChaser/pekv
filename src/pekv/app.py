# src/pekv/app.py
from textual.app import App, ComposeResult
from textual.widgets import Static


class PekvApp(App):
    CSS = """
    #greeting {
        text-align: center;
        margin: 2 0;
        color: green;
    }
    """

    def compose(self) -> ComposeResult:
        yield Static("Hello from pekv!", id="greeting")


def run():
    app = PekvApp()
    app.run()

import os
from rich.console import COLOR_SYSTEMS
from rich.style import Style
from termcolor import colored
from nxc.console import nxc_console
from nxc.paths import NXC_PATH


def write_log(data, log_name):
    logs_dir = os.path.join(NXC_PATH, "logs")
    with open(os.path.join(logs_dir, log_name), "w") as log_output:
        log_output.write(data)


def highlight(text, color="yellow"):
    if color == "yellow":
        return f"{colored(text, 'yellow', attrs=['bold'])}"
    elif color == "red":
        return f"{colored(text, 'red', attrs=['bold'])}"


def colorize(text, style):
    """Color text with a rich style such as "bold #f85149", downgraded to the colors the terminal supports"""
    # rich keeps bold with NO_COLOR, termcolor (highlight) prints no escape code at all
    return Style.parse(style).render(text, color_system=None if nxc_console.no_color else COLOR_SYSTEMS.get(nxc_console.color_system))

"""Who may ask the plugin's changes, its reads as root and its watch service (0.1.2, the sweep after the review's
PLT-H1, 2026-11-25; 0.1.3, the user's choice of 2026-11-25: show_program and dump, read through sudo -n, the page's
too). Its changes are asked only from its page (PAGE_ONLY_HOOKS, as liminal-libs 1.66.0's apps/asking.py and
liminal-platform 0.34.0 read them): a program loaded into the kernel, attached, detached or unloaded, as root through
sudo -n. Another plugin's ask is refused, and so is an ask that names no one; over HTTP the platform also asks its login
whether you are at the page. Its watch service is asked only by another plugin (PLUGIN_ONLY_HOOKS), as it was built to
be: the page's ask and an ask that names no one are refused. Before, any program on this PC asked either with two
headers: where sudo runs bpftool without a password a program was loaded into the kernel as root, its second
confirmation (accept_load) being only an argument, and on any machine a watch was started and all it saw read. Read
again (refresh) is the page's alone too (0.1.4; the user, 2026-11-26: "Page-only"); its status and its tabs are asked by
anyone, as before, but asked by another plugin they start no read and hold no programs, maps or links (0.1.5), nor
asked naming no one (0.1.6, Monday list item 7), the command line naming its page; the platform's attach, which names
no one, still reads for its page. Asked through the library's own App (its ask names who asks as the platform's
does), over conftest's stand-in machines and watches: nothing runs."""
from __future__ import annotations

import json
import threading
import types

import pytest

pytest.importorskip("liminal_libs.apps.asking", reason="no hook is held to who asks it before liminal-libs 1.66.0")

from liminal_libs import internal  # noqa: E402 - after the skip, as each of these
from liminal_libs.apps import App, asking  # noqa: E402
from liminal_libs.apps.authorization import EnvironmentLogin  # noqa: E402
from liminal_libs.machines.plugin import MachinePlugin  # noqa: E402
import plugin_platform_ebpf as plugin  # noqa: E402
import plugin_platform_ebpf.__main__ as cli  # noqa: E402
from plugin_platform_ebpf import MACHINE  # noqa: E402

CHANGES = ("load_program", "attach_program", "detach_program", "unload_program")
WATCHES = ("watch_start", "watch_read", "watch_stop")
ROOT_READS = ("show_program", "dump")  # reads as root through sudo -n: the page's alone since 0.1.3
PAGE_READS = ("refresh",)  # the runtime read again at once, as root on Linux: the page's alone since 0.1.4
READS = ("present", "status", "compare", "functions")
LOAD = ("/home/you/drop.o", None, "xdp", True)  # a load with its second confirmation said, as a program would send it
PIN = "/sys/fs/bpf/liminal_drop"
ASKS = {  # each change as an ask, and the command it runs as root when its page asks it
    "load_program": (LOAD, ["bpftool", "prog", "load", "/home/you/drop.o", PIN, "type", "xdp"]),
    "attach_program": (("xdp", "eth0", PIN, None, None, None, False, True),  # XDP on eth0, its confirmation said too
                       ["bpftool", "net", "attach", "xdp", "pinned", PIN, "dev", "eth0"]),
    "detach_program": ((7,), ["bpftool", "link", "detach", "id", "7"]),
    "unload_program": (("/sys/fs/bpf/sd_devices", True),  # a pin that is not Liminal's, its confirmation said
                       ["rm", "-f", "/sys/fs/bpf/sd_devices"]),
}


class Neighbour(MachinePlugin):
    """Another plugin of the platform, asking the eBPF plugin through its app as any plugin may (a firewall's Filter
    tab, trapdoor, or the MCP plugin for a local agent)."""

    name, title = "neighbour", "Neighbour"

    def wants(self, hook, *args):
        """Not a hook: one of the eBPF plugin's asked through the app."""
        return self.app.ask("ebpf", hook, *args)


class Platform(App):
    """The library's App asking as the platform does: from its page's route, the page named in so many words, or from
    its own code, no one named."""

    NAME, TITLE, ICON = "platform", "Platform", "chip"

    def from_page(self, hook, *args):
        """As the page's route asks a hook."""
        with asking.asking(asking.PAGE):
            return self.ask("ebpf", hook, *args)

    def on_its_own(self, hook, *args):
        """As the app's own code asks a hook, or a program over HTTP whom the login does not show at the page: no one
        named."""
        with asking.asking(None):
            return self.ask("ebpf", hook, *args)


def read_done() -> None:
    """Every reading thread ended (5 s each at most)."""
    for t in [t for t in threading.enumerate() if t.name == plugin.READER]:
        t.join(5)


@pytest.fixture
def attached():
    """attach(plugin) -> (app, neighbour): the plugin attached with another plugin to an app, naming no one as the
    platform attaches it, the read its attach began done; each let go after the test."""
    held: list[tuple[Platform, Neighbour, object]] = []

    def attach(p):
        app, neighbour = Platform(log=lambda m: None, login=EnvironmentLogin(env={})), Neighbour()
        with asking.asking(None):
            app.attach(p)
        app.attach(neighbour)
        held.append((app, neighbour, p))
        read_done()
        assert p.snapshot() is not None  # asked naming no one: the read its attach made, none started for this ask
        return app, neighbour
    yield attach
    for app, neighbour, p in held:
        app.detach(neighbour.name)
        app.detach(p.name)


def test_its_changes_and_read_again_are_said_to_be_the_pages_its_watches_another_plugins_and_its_tabs_anyones():
    assert set(ASKS) == set(CHANGES)
    assert set(internal.page_only(MACHINE)) == {*CHANGES, *ROOT_READS, *PAGE_READS}  # what the platform reads
    assert set(internal.plugin_only(MACHINE)) == set(WATCHES)
    assert internal.problems(MACHINE) == []  # each a hook of its own, none in both words, no tab's among the watches
    assert set(MACHINE.HOOKS) >= {*CHANGES, *ROOT_READS, *PAGE_READS, *WATCHES, *READS}
    nobody = "This ask names no asker: neither the page nor a plugin."
    for hook in (*CHANGES, *ROOT_READS, *PAGE_READS):
        assert asking.refusal(MACHINE, hook, asking.PAGE) == ""
        assert asking.refusal(MACHINE, hook, "neighbour") == (f"ebpf's {hook} is asked only from its page, never by "
                                                              "another plugin: neighbour asked it.")
        assert asking.refusal(MACHINE, hook, None) == f"ebpf's {hook} is asked only from its page. {nobody}"
    for hook in WATCHES:
        assert asking.refusal(MACHINE, hook, "neighbour") == ""
        assert asking.refusal(MACHINE, hook, asking.PAGE) == (f"ebpf's {hook} is asked only by another plugin, never "
                                                              "from a page or by a program.")
        assert asking.refusal(MACHINE, hook, None) == f"ebpf's {hook} is asked only by another plugin. {nobody}"
        assert asking.refusal(MACHINE, hook, "ebpf") == (f"ebpf's {hook} is asked only by another plugin, not by ebpf "
                                                         "itself.")
    for hook in READS:
        assert {asking.refusal(MACHINE, hook, who) for who in (asking.PAGE, "neighbour", None)} == {""}


def test_another_plugin_or_no_one_asking_a_change_runs_nothing_and_its_page_does(linux, attached):
    """On a Linux where sudo runs bpftool without a password, so a change asked runs as root at once: each of the four,
    asked by another plugin and by no one with every confirmation said, runs and reads nothing; asked from the page,
    it runs."""
    p, fake, _ = linux()
    app, neighbour = attached(p)
    fake.commands.clear()
    for hook in CHANGES:
        args, _ = ASKS[hook]
        for ask in (lambda: neighbour.wants(hook, *args), lambda: app.on_its_own(hook, *args)):
            with pytest.raises(asking.AskRefused, match=f"ebpf's {hook} is asked only from its page") as refused:
                ask()
            assert refused.value.status == 403 and refused.value.hook == hook
    assert fake.commands == [] and fake.changes == []  # nothing run as root, and nothing read
    assert neighbour.wants("present") is True and neighbour.wants("status")["valid"]  # its reads, as before
    assert len(neighbour.wants("functions")["tables"][0]["rows"]) == 9
    assert fake.commands == [] and fake.changes == []  # answered from what was read last
    for ask in (lambda: neighbour.wants("refresh"), lambda: app.on_its_own("refresh")):  # Read again: the page's alone
        with pytest.raises(asking.AskRefused, match="ebpf's refresh is asked only from its page") as refused:
            ask()
        assert refused.value.status == 403 and refused.value.hook == "refresh"
    assert fake.commands == [] and fake.changes == []  # the runtime not read again for them
    assert app.from_page("refresh")["ok"] is True and fake.commands and fake.changes == []
    for hook in CHANGES:  # its page's form, each confirmation said: run as root, through sudo -n
        args, command = ASKS[hook]
        assert app.from_page(hook, *args)["ok"] is True
        assert fake.changes[-1] == (True, command)
    assert len(fake.changes) == len(CHANGES)


def test_its_reads_as_root_are_the_pages_alone(linux, attached):
    """A program shown and a map dumped, each bpftool as root through sudo -n (0.1.3): asked by another plugin or by no
    one, refused with nothing run; asked from the page (the Functions tab's forms), answered as before."""
    p, fake, _ = linux()
    app, neighbour = attached(p)
    fake.commands.clear()
    asks = {"show_program": (31,), "dump": (3,)}
    for hook, args in asks.items():
        for ask in (lambda: neighbour.wants(hook, *args), lambda: app.on_its_own(hook, *args)):
            with pytest.raises(asking.AskRefused, match=f"ebpf's {hook} is asked only from its page") as refused:
                ask()
            assert refused.value.status == 403 and refused.value.hook == hook
    assert fake.commands == []  # nothing read as root
    assert app.from_page("show_program", 31)["said"] == "program 31: liminal_drop, xdp"
    assert app.from_page("dump", 3)["said"] == "map 3: 2 entries"
    assert fake.commands and any(root for root, _ in fake.commands) and fake.changes == []


@pytest.mark.parametrize("system", ["linux", "windows"])
def test_the_watch_service_is_another_plugins_alone_never_the_pages_or_no_ones(system, linux, windows, attached):
    """On Linux, where a watch is bpftrace as root, and on Windows, where it is a capture and ETW's sessions, which this
    PC opens unelevated: the page's ask and an ask that names no one start, read and stop nothing; another plugin's
    does each, as the firewalls' Filter tabs and trapdoor are to."""
    p, _, factory = linux() if system == "linux" else windows(reclaim=lambda: None)
    app, neighbour = attached(p)
    for ask in (lambda: app.from_page("watch_start", ["process"]), lambda: app.on_its_own("watch_start", ["process"]),
                lambda: app.from_page("watch_start", ["process", "file"], {"pid": 4242})):
        with pytest.raises(asking.AskRefused, match="ebpf's watch_start is asked only by another plugin") as refused:
            ask()
        assert refused.value.status == 403
    assert factory.asked == [] and factory.made == []  # no watch made: on Linux a bpftrace would have been started
    started = neighbour.wants("watch_start", ["process"], {"pid": 4242})
    assert started["kinds"] == ["process"] and started["system"] == system and not started["stopped"]
    assert factory.asked == [(frozenset({"process"}), {"pid": 4242})]
    factory.made[0].feed("process", "exec", pid=7, ppid=1, program="sh", path="/bin/sh")
    for hook in ("watch_read", "watch_stop"):  # its id in hand, the page and no one still read and stop nothing
        for ask in (lambda: app.from_page(hook, started["id"]), lambda: app.on_its_own(hook, started["id"])):
            with pytest.raises(asking.AskRefused, match=f"ebpf's {hook} is asked only by another plugin"):
                ask()
    assert not factory.made[0].stopped
    assert neighbour.wants("watch_read", started["id"])["events"][0]["path"] == "/bin/sh"
    assert neighbour.wants("watch_stop", started["id"]) == {"id": started["id"], "stopped": True, "error": ""}
    assert factory.made[0].stopped and len(factory.made) == 1


def test_no_hook_is_left_undeclared():
    """0.1.4, closed by default (liminal-libs 1.107.0): every hook it answers says who may ask it, so none is left to
    the default and the library's conformance has no warning. Read from its words, so it holds on an older library."""
    from liminal_libs.sources import conformance

    said = {h for word in ("READ_HOOKS", "SERVICE_HOOKS", "PLUGIN_ONLY_HOOKS", "PAGE_ONLY_HOOKS")
            for h in internal.declared(MACHINE, word)} | {t.as_dict()["hook"] for t in MACHINE.TABS}
    own = [h for h in MACHINE.interface()["hooks"] if h not in ("setup", "run", "scan")]
    assert own and [h for h in own if h not in said] == []
    assert set(PAGE_READS) <= set(internal.declared(MACHINE, "PAGE_ONLY_HOOKS"))
    assert not set(PAGE_READS) & set(internal.declared(MACHINE, "READ_HOOKS"))  # not opened again as a read
    warnings = getattr(conformance, "warnings", None)  # liminal-libs 1.107.0
    assert warnings is None or warnings(MACHINE) == []


def test_a_status_or_tab_another_plugin_or_no_one_asks_starts_no_root_read_and_holds_no_listing(linux, attached, clock,
                                                                                                monkeypatch):
    """0.1.5 (Liminal's complete review, item 14's P2-2): Read again is the page's (0.1.4), yet a status asked once the
    last read was older than READ_S started the same read, sudo -n and all, on a thread, for whoever asked. Asked by
    another plugin (the MCP plugin's, for an agent you granted it), the status and the tabs now start no read: they are
    answered from the read kept, without its programs, maps and links (listed as root). Its page's status reads again
    and holds them. 0.1.6 (Monday list item 7; the user: "Yes, change it"): so is one naming no one answered, which was
    the page's while the platform (0.42.1) drew the page naming no one; 0.42.2 names its page when its login shows you
    there. Each reading thread is counted as it is made, so no timing is relied on."""
    p, fake, _ = linux()
    app, neighbour = attached(p)
    started = []

    class Counted(threading.Thread):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            started.append(self.name)
    monkeypatch.setattr(plugin, "threading", types.SimpleNamespace(**{**vars(threading), "Thread": Counted}))
    clock.t += plugin.READ_S + 1  # the last read is old: a status of the page's would read again
    ran = list(fake.commands)
    for ask in (neighbour.wants, app.on_its_own):  # another plugin; no one (a program's read, the platform's own code)
        told = ask("status")
        for tab in ("compare", "functions"):
            assert ask(tab)["tables"]  # answered, from the read kept
        assert started == [] and fake.commands == ran  # no thread made, nothing run (sudo -n neither)
        assert told["valid"] is True and "listed on its page alone" in told["lists"]
        assert told["forms"] == [] and told["actions"] == []
        titles = [t["title"] for t in told["tables"]]
        assert titles and not {"Programs", "Maps", "Links"} & set(titles)
        assert "liminal_drop" not in repr(told)  # a program the read listed as root
    whole = app.from_page("status")  # the page's: read again on a thread, and every table
    assert started == [plugin.READER]
    assert {"Programs", "Maps", "Links"} <= {t["title"] for t in whole["tables"]} and "lists" not in whole
    assert "liminal_drop" in repr(whole) and whole["actions"]
    read_done()


def test_only_an_ask_that_names_its_page_is_its_page_s():
    """0.1.6 (Monday list item 7): for_its_page is true for an ask naming its page (asking.PAGE) alone: not for one
    that names no one, nor another plugin's, nor one naming the plugin itself, nor a word that is almost the page's."""
    assert asking.asker() is None and plugin.for_its_page() is False  # no one named
    for who, mine in ((asking.PAGE, True), (None, False), ("neighbour", False), ("mcp", False), ("ebpf", False),
                      ("PAGE", False), ("page ", False)):
        with asking.asking(who):
            assert plugin.for_its_page() is mine, who
    with plugin.as_its_page():
        assert asking.asker() == asking.PAGE and plugin.for_its_page() is True
    assert asking.asker() is None  # the asker before, put back


def test_a_library_that_names_no_asker_never_counts_as_its_page(linux, monkeypatch, capsys):
    """0.1.6 (the user, 2026-12-01: "Raise floor to 1.66.0"): the plugin needs liminal-libs 1.66.0, whose
    apps/asking.py names who asks. Were the module missing all the same (a library below the floor), no ask would be
    its page's, not even one the page makes, nor the command line's: until now every one was."""
    p, fake, _ = linux()
    monkeypatch.setattr(cli, "MACHINE", p)
    monkeypatch.setattr(plugin, "asking", None)  # the module missing, as on a library before 1.66.0
    assert plugin.for_its_page() is False
    with plugin.as_its_page():  # nothing to name its page with
        assert plugin.for_its_page() is False
    with asking.asking(asking.PAGE):  # the page's ask, which the plugin cannot hear
        st = p.status()
    read_done()
    assert fake.commands == [] and st["tables"] == [] and st["summary"].endswith("not read yet: its page reads it")
    assert cli.main(["status"]) == 0  # read by the command itself, then printed as no one's
    printed = json.loads(capsys.readouterr().out)
    assert "lists" in printed and not {"Programs", "Maps", "Links"} & {t["title"] for t in printed["tables"]}
    read_done()


def test_the_platforms_attach_naming_no_one_still_reads_for_its_pages_first_look(linux):
    """0.1.6: an ask that names no one starts no read now, and the platform attaches its plugins naming no one (the
    lifecycle is its own act, liminal-platform 0.42.2). Its attach reads all the same, on its thread, as before: its own
    read, so its page's first look waits on nothing; a one-shot command's attach reads nothing, as before. A status no
    one asks then starts none: it is answered from that read."""
    p, fake, _ = linux()
    with asking.asking(None):
        p.attach(types.SimpleNamespace(NAME="platform", once=False))
        assert asking.asker() is None
    read_done()
    assert fake.asked("uname -r") == 1 and p.snapshot() is not None  # read once, by its attach
    with asking.asking(None):
        assert p.status()["valid"] is True and "listed on its page alone" in p.status()["lists"]
    assert fake.asked("uname -r") == 1
    p.detach()
    q, qfake, _ = linux()
    with asking.asking(None):
        q.attach(types.SimpleNamespace(NAME="platform", once=True))  # a one-shot command's
        assert q.status()["summary"].endswith("not read yet: its page reads it")  # no one's ask reads nothing either
    read_done()
    assert qfake.commands == [] and q.snapshot() is None
    q.detach()


def test_the_command_line_prints_its_pages_from_a_shell_that_names_no_one(linux, monkeypatch, capsys):
    """0.1.6: python -m plugin_platform_ebpf status (the plugin's status as the platform's page reads it), compare and
    functions print what its page draws, as before: they name its page, since an ask naming no one now holds no
    programs, maps or links. The asker before is put back after."""
    p, fake, _ = linux()
    monkeypatch.setattr(cli, "MACHINE", p)
    with asking.asking(None):  # a shell, as the platform's own code: no one named
        assert cli.main(["status"]) == 0
        assert asking.asker() is None
    st = json.loads(capsys.readouterr().out)
    assert {"Programs", "Maps", "Links"} <= {t["title"] for t in st["tables"]} and "lists" not in st
    assert "liminal_drop" in json.dumps(st) and st["forms"] and st["actions"]
    read_done()


"""Check a finished benchmark, recalculate the archived data and write the report."""

import argparse
import csv
import math
import re
import statistics as stats
from pathlib import Path

from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.figure import Figure
from matplotlib.lines import Line2D
from scipy.stats import t

ROOT = Path(__file__).resolve().parent
ARCHIVE = ROOT / "archive"
REFERENCE = 58.9


def summarize(values):
    n = len(values)
    mean, sd = stats.mean(values), stats.stdev(values)
    se = sd / math.sqrt(n)
    # The archived R code uses qt(.95, n-1). A central 95% interval uses .975.
    half90, half95 = t.ppf([0.95, 0.975], n - 1) * se
    return dict(n=n, mean=mean, sample_sd=sd, median=stats.median(values),
                minimum=min(values), maximum=max(values), half90=half90,
                half95=half95, low95=mean - half95, high95=mean + half95)


def load_run(directory, snapshot=False):
    log = (directory / "mininet.txt").read_text().splitlines()
    lines = (directory / "rounds.csv").read_text().splitlines()
    if lines != [line[4:] for line in log if line.startswith("CSV,")]:
        raise ValueError("CSV does not match the retained Mininet output")
    rows = list(csv.DictReader(lines))
    n = len(rows)
    if n < 2 or [int(row["round"]) for row in rows] != list(range(1, n + 1)):
        raise ValueError("Expected at least two consecutive rounds starting at 1")
    if f"Completed {n} paired reports" not in log or "*** Done" not in log:
        raise ValueError("Incomplete Mininet run")
    snapshots = [line.split()[-1] for line in log if line.startswith("Threaded router snapshot:")]
    if bool(snapshots) != snapshot:
        raise ValueError(f"Unexpected router version in {directory}")
    for i in range(1, 5):
        if (f"r{i} mode=threads rekey_after_packets=10000000" not in log
                or f"r{i} completed ESP rekeys: 0, errors: 0, critical: 0" not in log):
            raise ValueError(f"Review settings, log errors or ESP rekeys on r{i}")
    if not any(line.startswith("Provider sample:") and "ESP(" in line for line in log):
        raise ValueError("ESP traffic was not confirmed")
    spec = next(line for line in log if line.startswith("TCP "))
    duration = int(re.search(r"rounds of (\d+)s", spec)[1])
    if f", {n} rounds of " not in spec:
        raise ValueError("Round count differs from the planned sample size")
    rates = {}
    for side in ("receiver", "sender"):
        rates[side] = [int(r[f"{side}_bps"]) / 1_000_000 for r in rows]
        for row, rate in zip(rows, rates[side]):
            # iperf prints the interval to tenths of a second and bps to integers.
            elapsed = float(row[f"{side}_interval_s"].split("-")[1])
            if (rate <= 0 or elapsed < duration - 0.1
                    or abs(int(row["bytes"]) * 8 / (rate * 1e6) - elapsed) > 0.051):
                raise ValueError(f"Inconsistent {side} data for round {row['round']}")
    revision = snapshots[0] if snapshot else log[0]
    return rates, duration, rows[0]["started_utc"][:10], revision[:7]


def archive_data():
    data = {}
    for name in ("hipvpls", "l3-vpn"):
        data[name] = [float(v) for v in (ARCHIVE / name / "throughput.txt").read_text().split()]
    for name in ("upload", "download", "ping"):
        # Match the thesis plotting scripts. The speedtest logger already divided by 1024.
        scale = 1 if name == "ping" else 1024
        lines = (ARCHIVE / "throughput" / f"{name}.txt").read_text().splitlines()
        data[name] = [float(v) / scale for v in lines[1:]]
    return data


INK, MUTED, RULE = "#132D42", "#475E72", "#D4DEE5"
TEAL, ORANGE = "#00746E", "#AD4A12"


def label(fig, x, y, value, size=10, color=INK, bold=False, align="left"):
    fig.text(x, 1 - y, value, size=size, color=color, weight="bold" if bold else "normal",
             va="center", ha=align, linespacing=1.5)


def rule(fig, y):
    fig.add_artist(Line2D([0.08, 0.92], [1 - y] * 2, lw=0.8, color=RULE))


def page(number, section, title):
    fig = Figure(figsize=(8.27, 11.69))
    label(fig, .08, .054, "HIP-VPLS    /    REPRODUCTION", 9, TEAL, True)
    label(fig, .92, .054, section, 9, MUTED, align="right")
    rule(fig, .077)
    label(fig, .08, .122, title, 23, bold=True)
    rule(fig, .937)
    label(fig, .08, .957, "Building scalable and secure L2 and L3 overlays with Host Identity Protocol", 8, MUTED)
    label(fig, .92, .957, f"{number}  /  3", 8, MUTED, True, "right")
    return fig


def table(fig, top, xs, rows, step=.038):
    for i, row in enumerate(rows):
        y = top + i * step
        for j, (x, value) in enumerate(zip(xs, row)):
            label(fig, x, y, value, 9 if not i else 10, MUTED if not i else INK,
                  not i or not j, "right" if j else "left")
        rule(fig, y + step / 2)


def chart(fig, top, height, units):
    ax = fig.add_axes([.15, 1 - top - height, .76, height])
    ax.spines[:].set_visible(False)
    ax.tick_params(length=0, pad=7, colors=MUTED, labelsize=9)
    ax.set_ylabel(units, color=MUTED, fontsize=9, labelpad=8)
    ax.grid(axis="y", linewidth=.55, color=RULE)
    ax.set_axisbelow(True)
    return ax


def live_page(series, results, seconds, date, revisions):
    fig = page(1, "§3.2   /   PAGE 25", "Throughput in threads mode")
    result = results["receiver"]
    n, mean = result["n"], result["mean"]
    diff = mean - REFERENCE
    label(fig, .08, .165, "The original test ran in an Ubuntu 22.04 VM under UTM on an M1 MacBook running macOS.", 9.5, MUTED)
    label(fig, .08, .187, f"New run    ·    {date}    ·    Docker Compose    ·    {n} TCP transfers    ·    {seconds} seconds each", 9, MUTED)
    for x, heading, value, color in [
        (.08, "RECEIVER MEAN", f"{mean:.2f} Mbit/s", TEAL),
        (.41, "THESIS MEAN", "58.9 Mbit/s", ORANGE),
        (.71, "DIFFERENCE", f"{diff / REFERENCE:+.1%}", INK),
    ]:
        label(fig, x, .227, heading, 9, color, True)
        label(fig, x, .263, value, 19, color, True)
    rule(fig, .304)
    label(fig, .08, .345, f"Receiver throughput by round   /   {revisions[0]}", 13, bold=True)
    ax = chart(fig, .39, .216, "Mbit/s")
    ax.axhline(REFERENCE, color=ORANGE, lw=1.25, ls="--", label="Thesis mean")
    ax.axhline(mean, color=TEAL, lw=1.25, label="New mean")
    ax.plot(range(1, n + 1), series, "o-", color=TEAL, lw=.65, ms=3, alpha=.82)
    ax.set_xlim(.5, n + .5)
    ax.set_xticks(sorted({1, n, *range(max(n // 5, 1), n, max(n // 5, 1))}))
    ax.margins(y=.13)
    ax.legend(loc="lower right", bbox_to_anchor=(1.02, 1.01), ncol=2, frameon=False,
              fontsize=8.5, labelcolor=INK)
    rows = [["Router code", "Rounds", "Mean", "95% CI", "Median", "Range"]]
    for revision, key in zip(revisions, ("receiver", "snapshot_receiver")):
        r = results[key]
        rows.append([revision, str(r["n"]), f"{r['mean']:.2f}", f"{r['low95']:.2f} – {r['high95']:.2f}",
                     f"{r['median']:.2f}", f"{r['minimum']:.2f} – {r['maximum']:.2f}"])
    table(fig, .667, [.08, .328, .423, .62, .73, .92], rows, .035)
    direction = "above" if diff > 0 else "below"
    comparison = (f"The main run averaged {abs(diff):.2f} Mbit/s {direction} the thesis mean."
                  if abs(diff) >= .005 else "The two means agree to two decimal places.")
    label(fig, .08, .791, comparison, 12, bold=True)
    note = ("The second row uses the last router revision before the samples were archived."
            if len(revisions) > 1 else "")
    label(fig, .08, .851,
          "One iperf 2 stream ran from h1 to h2 after HIP setup. All four routers used a\n"
          "10,000,000-packet threshold. No ESP rekeys were logged. Rates are in Mbit/s.\n"
          "Student’s t intervals assume independent rounds within each run.\n" + note, 10)
    if "means_of_10_rounds" in results:
        grouped = results["means_of_10_rounds"]
        label(fig, .08, .91, f"Grouping rounds by tens gives a 95% interval of {grouped['low95']:.2f}–{grouped['high95']:.2f} Mbit/s for the main run.", 9, MUTED)
    return fig


def archive_page(results):
    fig = page(2, "§§3.2–3.3   /   PAGES 25–29", "Rechecking the thesis data")
    label(fig, .08, .179, "The saved samples reproduce both printed Mininet results.", 12, bold=True)
    label(fig, .08, .226, "The thesis describes 100 rounds for each setup. Each saved file contains 21 values.\n"
          "Only the L2 experiment was rerun. The L3 figures below use archived data.", 10)
    rows = [["Mininet", "Published", "Original script", "Two-sided 95% CI"]]
    for name, title, printed in [("hipvpls", "HIP-VPLS", "58.9 ± 0.52"), ("l3-vpn", "L3-VPN", "19.7 ± 0.06")]:
        r = results[name]
        rows.append([title, printed, f"{r['mean']:.3f} ± {r['half90']:.3f}",
                     f"{r['low95']:.3f} – {r['high95']:.3f}"])
    table(fig, .293, [.08, .42, .67, .92], rows)
    label(fig, .08, .457, "All rates above are in Mbit/s. The scripts use the 95th percentile of Student’s t.\n"
          "With symmetric limits that covers 90%. A two-sided 95% interval uses the 97.5th\n"
          "percentile. The mean stays the same.", 10)
    label(fig, .08, .548, "Intel N95 testbed   /   Table 3.1", 14, bold=True)
    label(fig, .08, .598, "Each cell gives the published value followed by the recalculation from 50 saved\n"
          "observations. These observations came from the original hardware testbed.", 10)
    rows = [["Statistic", "Upload", "Download", "Latency (ms)"]]
    for key, name, up, down, ping in [
        ("mean", "Mean", "46.1", "48.2", "5.0"),
        ("sample_sd", "Sample SD", "7.1", "2.3", "0.19"),
        ("median", "Median", "44.8", "48.8", "4.9"),
        ("minimum", "Minimum", "14.3", "40.0", "4.6"),
        ("maximum", "Maximum", "61.3", "50.4", "5.4"),
    ]:
        rows.append([name] + [f"{value}  /  {results[col][key]:.3f}"
                              for col, value in zip(("upload", "download", "ping"), (up, down, ping))])
    table(fig, .658, [.08, .456, .695, .92], rows, .033)
    label(fig, .08, .888, "The thesis labels the rates Mbit/s. Its logger and plots each divide by 1,024, giving\n"
          "Mibit/s. The recalculation keeps this convention to make the table comparable.", 9, MUTED)
    return fig


def crypto_page():
    fig = page(3, "§3.1   /   FIGURES 3.1–3.2", "AES-256 and HMAC timings")
    label(fig, .08, .185, "The points and error bars use the archived means and confidence limits. The files\n"
          "contain summary values only. The Intel CPU benchmarks were not rerun.", 10)
    total = {"Python": 0, "Hybrid": 0, "Native": 0}
    for top, name, title in [(.29, "aes", "AES-256 encryption"), (.58, "hmac", "HMAC calculation")]:
        label(fig, .08, top - .046, title, 13, bold=True)
        ax = chart(fig, top, .183, "Time (µs)")
        with (ARCHIVE / "crypto" / f"clean-data-{name}.txt").open() as source:
            rows = list(csv.DictReader(source))
        for kind, color, marker in zip(total, (INK, TEAL, ORANGE), ("o", "s", "^")):
            data = [r for r in rows if r["Type"] == kind and r["Op"] == "Enc"]
            xs = [int(r["Block"]) for r in data]
            ys = [float(r["Mean"]) for r in data]
            lower = [y - float(r["CIN"]) for r, y in zip(data, ys)]
            upper = [float(r["CIP"]) - y for r, y in zip(data, ys)]
            total[kind] += ys[xs.index(1456)]
            ax.errorbar(xs, ys, yerr=[lower, upper], color=color, label=kind, marker=marker,
                        capsize=3, ms=4, lw=1.25, elinewidth=.9)
        ax.set_xticks(xs)
        ax.set_ylim(bottom=0)
        if name == "aes":
            ax.legend(loc="lower right", bbox_to_anchor=(1.03, 1.03), ncol=3, frameon=False,
                      fontsize=8.5, labelcolor=INK)
        else:
            ax.set_xlabel("Message size (bytes)", color=MUTED, fontsize=9, labelpad=7)
    label(fig, .08, .846, "Combined mean times at 1,456 bytes", 12, bold=True)
    label(fig, .08, .891, f"Python took {total['Python']:.2f} µs, hybrid {total['Hybrid']:.2f} µs and native {total['Native']:.2f} µs. "
          f"The speedups were {total['Python']/total['Hybrid']:.2f}× and\n"
          f"{total['Python']/total['Native']:.2f}×. This is the largest saved size. The thesis discusses 1,500 bytes.", 9.5)
    return fig


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=ROOT,
                        help="Directory containing threads/ and optionally snapshot/")
    directory = parser.parse_args().directory
    rates, seconds, date, revision = load_run(directory / "threads")
    revisions = [revision]
    if (directory / "snapshot").is_dir():
        older, duration, _, code = load_run(directory / "snapshot", snapshot=True)
        if seconds != duration:
            raise ValueError("Runs used different iperf durations")
        rates.update({f"snapshot_{side}": values for side, values in older.items()})
        revisions.append(code)
    results = {name: summarize(series) for name, series in {**rates, **archive_data()}.items()}
    primary = rates["receiver"]
    if len(primary) >= 20 and len(primary) % 10 == 0:
        batches = [stats.mean(primary[i:i+10]) for i in range(0, len(primary), 10)]
        results["means_of_10_rounds"] = summarize(batches)
    with (directory / "summary.csv").open("w", newline="") as target:
        writer = csv.writer(target, lineterminator="\n")
        writer.writerow(["source", "series", "unit", *results["receiver"]])
        for name, row in results.items():
            unit = {"upload": "Mibit/s", "download": "Mibit/s", "ping": "ms"}.get(name, "Mbit/s")
            source = "live" if name in rates or name == "means_of_10_rounds" else "archive"
            writer.writerow([source, name, unit, *row.values()])
    with PdfPages(directory / "results.pdf", metadata={"Title": "HIP-VPLS reproduction"}) as pdf:
        pdf.savefig(live_page(rates["receiver"], results, seconds, date, revisions))
        pdf.savefig(archive_page(results))
        pdf.savefig(crypto_page())
    r = results["receiver"]
    print(f"Receiver: {r['mean']:.2f} ± {r['half95']:.2f} Mbit/s (95% CI, n={r['n']})")


if __name__ == "__main__":
    main()

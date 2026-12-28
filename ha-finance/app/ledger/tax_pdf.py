"""Deterministic A4-Landscape German Finanzamt PDF generator (Anlage KAP Berechnungsnachweis)."""

from __future__ import annotations

from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

from fpdf import FPDF
from fpdf.enums import Align, TableCellFillMode
from fpdf.fonts import FontFace

_EVENT_LABELS_DE: dict[str, str] = {
    "dividend": "Dividende",
    "distribution": "Ausschüttung",
    "interest": "Zinsen",
    "vorabpauschale": "Vorabpauschale",
    "tax_adjustment": "Ausl. Quellensteuer",
}


def _safe(text: object) -> str:
    """Convert text cleanly to Latin-1 for built-in PDF Helvetica (supports äöüß§)."""
    s = str(text if text is not None else "")
    for src, dst in (
        ("€", "EUR"),
        ("—", "-"),
        ("–", "-"),
        ("−", "-"),
        ("÷", "/"),
        ("→", "->"),
        ("·", "|"),
        ("„", '"'),
        ("“", '"'),
        ("’", "'"),
    ):
        s = s.replace(src, dst)
    return s.encode("latin-1", errors="replace").decode("latin-1")


def _fmt_de_date(val: date | None) -> str:
    if val is None:
        return "-"
    return val.strftime("%d.%m.%Y")


def _fmt_de_num(val: Decimal | None, decimals: int = 2, *, signed: bool = False) -> str:
    """Format Decimal in standard German notation (1.234,56)."""
    if val is None:
        return "-"
    prefix = "+" if (signed and val > 0) else ""
    us = f"{val:,.{decimals}f}"
    de = us.replace(",", "_").replace(".", ",").replace("_", ".")
    return f"{prefix}{de}"


def _fmt_de_eur(val: Decimal | None, *, signed: bool = False) -> str:
    if val is None:
        return "-"
    return f"{_fmt_de_num(val, 2, signed=signed)} EUR"


def _fmt_de_fx(val: Decimal | None) -> str:
    if val is None:
        return "-"
    return str(val).replace(".", ",")


class _TaxReportPDF(FPDF):
    def __init__(self, *, tax_year: int, generated_at: str) -> None:
        super().__init__(orientation="L", unit="mm", format="A4")
        self._tax_year = tax_year
        self._generated_at = generated_at
        self.set_margins(10, 10, 10)
        self.set_auto_page_break(auto=True, margin=13)
        self.alias_nb_pages()

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_font("Helvetica", "I", 7.5)
        self.set_text_color(100, 116, 139)
        self.cell(
            0,
            5,
            _safe(f"Anlage KAP - Berechnungsnachweis {self._tax_year} (Fortsetzung)"),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        self.ln(1)

    def footer(self) -> None:
        self.set_y(-9.5)
        self.set_font("Helvetica", "I", 7.5)
        self.set_text_color(100, 116, 139)
        self.cell(
            210,
            5,
            _safe(
                f"Erstellt am {self._generated_at} | "
                "Wechselkursquelle: Deutsche Bundesbank / EZB-Referenzkurse (Zeitreihe BBEX3)"
            ),
            align=Align.L,
        )
        self.cell(0, 5, _safe(f"Seite {self.page_no()} / {{nb}}"), align=Align.R)


def render_anlage_kap_pdf(ctx: dict[str, Any]) -> bytes:
    """Render a formal A4-Landscape German Finanzamt Anlage KAP calculation PDF."""
    tax_year = int(ctx["tax_year"])
    generated_at = datetime.now(UTC).strftime("%d.%m.%Y %H:%M UTC")
    kap_rows = ctx["kap_rows"]
    sales = ctx["sales"]
    incomes = ctx["incomes"]
    totals = ctx["totals"]
    any_foreign = any(getattr(k, "is_foreign", False) for k in kap_rows) or not kap_rows

    pdf = _TaxReportPDF(tax_year=tax_year, generated_at=generated_at)
    pdf.add_page()

    hdr_style = FontFace(emphasis="BOLD", color=(30, 41, 59), fill_color=(241, 245, 249))
    sub_style = FontFace(emphasis="BOLD", color=(15, 23, 42), fill_color=(239, 246, 255))
    tot_style = FontFace(emphasis="BOLD", color=(15, 23, 42), fill_color=(226, 232, 240))

    # Title & metadata
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 13.5)
    pdf.cell(
        0,
        7,
        _safe(f"Anlage KAP - Berechnungsnachweis für Kapitalerträge ({tax_year})"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    accts_label = ", ".join(f"{k.account_alias} ({k.institution_country})" for k in kap_rows) or "-"
    scope_label = (
        "Ausländisches Depot (ohne inländischen Steuerabzug)"
        if any_foreign
        else "Inländisches Depot (Nachrichtliche Aufstellung)"
    )
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(
        0,
        5,
        _safe(f"Veranlagungszeitraum: {tax_year} | Depot(s): {accts_label} | {scope_label}"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(1.5)

    # Formal methodology box for Finanzamt Sachbearbeiter
    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(203, 213, 225)
    pdf.set_text_color(30, 41, 59)
    pdf.set_font("Helvetica", "", 7.5)
    method_text = (
        "Berechnungsmethodik (§ 20 Abs. 2 & Abs. 4 Satz 1, 7 EStG): "
        "Die Ermittlung der Veräußerungsgewinne erfolgt nach dem streng chronologischen "
        "FIFO-Verfahren (First-In, First-Out) je Depot und Wertpapier mit getrennter "
        "Stichtagsumrechnung. Bei Mitarbeiteraktien (RSUs) entsprechen die Anschaffungskosten "
        "dem am Vesting-Tag als Arbeitslohn (§ 19 EStG) versteuerten Marktwert (Fair Market Value "
        "lt. Vesting-Belegen). Fremdwährungsbeträge werden zum amtlichen EZB-Referenzkurs der "
        "Deutschen Bundesbank (Zeitreihe BBEX3.D.USD.EUR.BB.AC.000, Angabe 1 EUR = X USD) "
        "umgerechnet - Anschaffungskosten zum Kurs am Anschaffungs-/Vesting-Tag, "
        "Veräußerungserlöse und Veräußerungskosten (Gebühren) zum Kurs am Verkaufstag. "
        "Fällt ein Datum auf ein Wochenende oder einen Bankfeiertag, wird der unmittelbar "
        "vorhergehende amtliche EZB-Referenzkurs verwendet (Spalte 'Kurs-Datum'). "
        "Formel je Tranche: Gewinn/Verlust (EUR) = (Erlös Orig. / Kurs Verkauf) - "
        "(Gebühr Orig. / Kurs Verkauf) - (Ansch.-Kosten Orig. / Kurs Ansch.). "
        "Dividenden und anrechenbare ausländische Quellensteuer (15 % US-Quellensteuer gem. "
        "DBA DE/USA Art. 10) werden zum EZB-Referenzkurs am Zahlungstag in EUR umgerechnet."
    )
    pdf.multi_cell(0, 3.7, _safe(method_text), border=1, fill=True)
    pdf.ln(3)

    # Section 1: Anlage KAP Summary
    pdf.set_font("Helvetica", "B", 10.5)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(
        0, 6, _safe("1. Zusammenfassung für die Anlage KAP (EUR)"), new_x="LMARGIN", new_y="NEXT"
    )
    pdf.set_font("Helvetica", "", 8)
    z19_lbl = (
        "Ausländische Kapitalerträge gesamt (Anlage KAP Z. 19)"
        if any_foreign
        else "Kapitalerträge gesamt (Inland / nachrichtlich)"
    )
    z20_lbl = (
        "  darin enthaltene Gewinne aus Aktienveräußerungen (Z. 20)"
        if any_foreign
        else "  darin enthaltene Gewinne aus Aktienveräußerungen"
    )
    z23_lbl = (
        "  darin enthaltene Verluste aus Aktienveräußerungen (Z. 23)"
        if any_foreign
        else "  darin enthaltene Verluste aus Aktienveräußerungen"
    )
    z41_lbl = (
        "Anrechenbare ausländische Steuern (Anlage KAP Z. 41)"
        if any_foreign
        else "Anrechenbare ausländische Quellensteuer"
    )
    with pdf.table(
        col_widths=(96, 141, 40),
        text_align=(Align.L, Align.L, Align.R),
        headings_style=hdr_style,
        line_height=5,
        borders_layout="ALL",
        cell_fill_color=(255, 255, 255),
        cell_fill_mode=TableCellFillMode.NONE,
    ) as table:
        r = table.row()
        r.cell("Position / Anlage KAP")
        r.cell("Erläuterung")
        r.cell("Betrag (EUR)")

        zinsen_vorab = totals["interest_eur"] + totals["vorabpauschale_eur"]
        r = table.row(style=tot_style)
        r.cell(_safe(z19_lbl))
        r.cell(
            _safe(
                f"Saldo Aktienveräußerungen ({_fmt_de_num(totals['gain_a_eur'])}) + "
                f"Dividenden brutto ({_fmt_de_num(totals['dividends_eur'])}) + "
                f"Zinsen/Vorabpauschale ({_fmt_de_num(zinsen_vorab)})"
            )
        )
        r.cell(_fmt_de_eur(totals["kap_z19_eur"]))

        r = table.row()
        r.cell(_safe(z20_lbl))
        r.cell(_safe("Positive Ergebnisse aus Aktienveräußerungen (§ 20 Abs. 2 Satz 1 Nr. 1 EStG)"))
        r.cell(_fmt_de_eur(totals["kap_z20_eur"]))

        r = table.row()
        r.cell(_safe(z23_lbl))
        r.cell(_safe("Negative Ergebnisse aus Aktienveräußerungen (Absolutbetrag)"))
        r.cell(_fmt_de_eur(totals["kap_z23_eur"]))

        r = table.row()
        r.cell(_safe("  darin enthaltene Dividenden & Ausschüttungen (brutto)"))
        r.cell(_safe("Vor Abzug ausländischer Quellensteuer (in Gesamtsumme enthalten)"))
        r.cell(_fmt_de_eur(totals["dividends_eur"]))

        if zinsen_vorab != 0:
            r = table.row()
            r.cell(_safe("  darin enthaltene Zinsen & Vorabpauschale"))
            r.cell(_safe("Zinserträge und steuerpflichtige Vorabpauschale"))
            r.cell(_fmt_de_eur(zinsen_vorab))

        r = table.row(style=sub_style)
        r.cell(_safe(z41_lbl))
        r.cell(
            _safe(
                "Einbehaltene, nach DBA anrechenbare ausländische Quellensteuer "
                "(z. B. 15 % US-Quellensteuer auf Dividenden)"
            )
        )
        r.cell(_fmt_de_eur(totals["foreign_tax_eur"]))

        if totals["german_tax_eur"] != 0:
            r = table.row()
            r.cell(_safe("Bereits einbehaltene deutsche Steuern"))
            r.cell(_safe("Kapitalertragsteuer / Solidaritätszuschlag / Kirchensteuer"))
            r.cell(_fmt_de_eur(totals["german_tax_eur"]))

    if any_foreign:
        pdf.set_font("Helvetica", "I", 7)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(
            0,
            4,
            _safe(
                "Hinweis: Zeilennummern (Z. 19, 20, 23, 41) entsprechen der Anlage KAP bis VZ 2025 "
                "(für spätere VZ bitte aktuelle amtliche Zeilennummern im ELSTER-Formular prüfen)."
            ),
            new_x="LMARGIN",
            new_y="NEXT",
        )
    pdf.ln(2.5)

    # Section 2: Stock Sales & Consumed FIFO Lots
    pdf.set_font("Helvetica", "B", 10.5)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(
        0,
        6,
        _safe(f"2. Einzelaufstellung Aktienveräußerungen & FIFO-Tranchen ({len(sales)} Verkäufe)"),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    if not sales:
        pdf.set_font("Helvetica", "I", 8)
        pdf.cell(
            0,
            5,
            _safe(f"Keine Aktienveräußerungen im Veranlagungszeitraum {tax_year}."),
            new_x="LMARGIN",
            new_y="NEXT",
        )
    else:
        # Total width = 277 mm (A4 landscape 297 - 2*10 margins)
        sale_widths = (19, 18, 17, 20, 22, 22, 14, 17, 18, 27, 20, 29, 34)
        sale_aligns = (
            Align.L,
            Align.L,
            Align.R,
            Align.R,
            Align.R,
            Align.R,
            Align.R,
            Align.R,
            Align.L,
            Align.R,
            Align.R,
            Align.R,
            Align.R,
        )
        for idx, e in enumerate(sales, 1):
            if pdf.get_y() > 175:
                pdf.add_page()
            pdf.set_font("Helvetica", "B", 8.3)
            pdf.set_text_color(15, 23, 42)
            pdf.cell(
                0,
                5.5,
                _safe(
                    f"Verkauf {idx}: {_fmt_de_date(e.trade_date)} | {e.account_alias} | "
                    f"{e.security_key} - {_fmt_de_num(e.quantity, 4)} Stk. zu "
                    f"{_fmt_de_num(e.unit_price_native, 4)} {e.currency} "
                    f"(EZB-Verkaufskurs: 1 EUR = {_fmt_de_fx(e.fx_rate)} {e.currency}, "
                    f"Kurs-Datum: {_fmt_de_date(e.fx_date)})"
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.set_font("Helvetica", "", 7)
            with pdf.table(
                col_widths=sale_widths,
                text_align=sale_aligns,
                headings_style=hdr_style,
                line_height=4.3,
                borders_layout="ALL",
                repeat_headings=1,
            ) as table:
                h = table.row()
                for col in (
                    "Grant-ID",
                    "Vest/Kauf",
                    "Stück",
                    f"Ansch.-Kurs ({e.currency})",
                    f"Erlös ({e.currency})",
                    f"Ansch.-K. ({e.currency})",
                    "Gebühr",
                    "EZB-Kurs",
                    "Kurs-Datum",
                    "Erlös (EUR)",
                    "Gebühr (EUR)",
                    "Ansch.-K. (EUR)",
                    "Gewinn/Verlust (EUR)",
                ):
                    h.cell(_safe(col))

                for sl in e.consumed_lots:
                    r = table.row()
                    r.cell(_safe(sl.award_id or "-"))
                    r.cell(_fmt_de_date(sl.lot_date))
                    r.cell(_fmt_de_num(sl.qty, 4))
                    r.cell(_fmt_de_num(sl.unit_cost_native, 4))
                    r.cell(_fmt_de_num(sl.proceeds_native, 2))
                    r.cell(_fmt_de_num(sl.cost_native, 2))
                    r.cell(_fmt_de_num(sl.fees_native, 2))
                    r.cell(_fmt_de_fx(sl.acq_fx_rate))
                    r.cell(_fmt_de_date(sl.acq_fx_date))
                    r.cell(_fmt_de_eur(sl.proceeds_eur))
                    r.cell(_fmt_de_eur(sl.fees_eur))
                    r.cell(_fmt_de_eur(sl.cost_eur))
                    r.cell(_fmt_de_eur(sl.gain_loss_eur, signed=True))

                cost_nat = sum((sl.cost_native for sl in e.consumed_lots), Decimal("0"))
                sr = table.row(style=sub_style)
                sr.cell(_safe(f"Summe ({len(e.consumed_lots)})"))
                sr.cell(_fmt_de_date(e.trade_date))
                sr.cell(_fmt_de_num(e.quantity, 4))
                sr.cell("-")
                sr.cell(_fmt_de_num(e.gross_native, 2))
                sr.cell(_fmt_de_num(cost_nat, 2))
                sr.cell(_fmt_de_num(e.fees_native, 2))
                sr.cell(_fmt_de_fx(e.fx_rate))
                sr.cell(_fmt_de_date(e.fx_date))
                sr.cell(_fmt_de_eur(e.gross_eur))
                sr.cell(_fmt_de_eur(e.fees_eur))
                sr.cell(_fmt_de_eur(e.cost_basis_eur))
                sr.cell(_fmt_de_eur(e.gain_loss_eur, signed=True))
            pdf.ln(2.5)

        pdf.set_font("Helvetica", "B", 8)
        with pdf.table(
            col_widths=(105, 44, 34, 46, 48),
            text_align=(Align.L, Align.R, Align.R, Align.R, Align.R),
            line_height=5.2,
            borders_layout="ALL",
            first_row_as_headings=False,
        ) as table:
            tr = table.row(style=tot_style)
            tr.cell(_safe(f"GESAMTSUMME VERÄUSSERUNGEN {tax_year} ({len(sales)} Verkäufe)"))
            tr.cell(_safe(f"Erlös: {_fmt_de_eur(totals['proceeds_eur'])}"))
            tr.cell(_safe(f"Gebühren: {_fmt_de_eur(totals['fees_eur'])}"))
            tr.cell(_safe(f"Ansch.-K.: {_fmt_de_eur(totals['cost_eur'])}"))
            tr.cell(_safe(f"Ergebnis: {_fmt_de_eur(totals['gain_a_eur'], signed=True)}"))

    pdf.ln(4)

    # Section 3: Dividends, Interest & Foreign Withholding Tax
    if pdf.get_y() > 165:
        pdf.add_page()
    pdf.set_font("Helvetica", "B", 10.5)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(
        0,
        6,
        _safe(f"3. Dividenden, Zinsen & Ausländische Quellensteuer ({len(incomes)} Buchungen)"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    if not incomes:
        pdf.set_font("Helvetica", "I", 8)
        pdf.cell(
            0,
            5,
            _safe(
                f"Keine Dividenden-, Zins- oder Quellensteuerbuchungen im "
                f"Veranlagungszeitraum {tax_year}."
            ),
            new_x="LMARGIN",
            new_y="NEXT",
        )
    else:
        pdf.set_font("Helvetica", "", 7.5)
        with pdf.table(
            col_widths=(22, 42, 32, 24, 27, 29, 21, 22, 29, 29),
            text_align=(
                Align.L,
                Align.L,
                Align.L,
                Align.L,
                Align.R,
                Align.R,
                Align.R,
                Align.L,
                Align.R,
                Align.R,
            ),
            headings_style=hdr_style,
            line_height=4.6,
            borders_layout="ALL",
            repeat_headings=1,
        ) as table:
            h = table.row()
            for col in (
                "Zahlungstag",
                "Depot / Konto",
                "Ertragsart",
                "Wertpapier",
                "Brutto (Orig.)",
                "Quellenst. (Orig.)",
                "EZB-Kurs",
                "Kurs-Datum",
                "Brutto (EUR)",
                "Ausl. Steuer (EUR)",
            ):
                h.cell(_safe(col))

            for inc in incomes:
                r = table.row()
                r.cell(_fmt_de_date(inc.trade_date))
                r.cell(_safe(inc.account_alias))
                r.cell(_safe(_EVENT_LABELS_DE.get(inc.event_type, inc.event_type)))
                r.cell(_safe(inc.security_key))
                r.cell(
                    f"{_fmt_de_num(inc.gross_native, 2)} {inc.currency}"
                    if inc.gross_native > 0
                    else "-"
                )
                r.cell(
                    f"-{_fmt_de_num(inc.foreign_wht_native, 2)} {inc.currency}"
                    if inc.foreign_wht_native > 0
                    else "-"
                )
                r.cell(_fmt_de_fx(inc.fx_rate))
                r.cell(_fmt_de_date(inc.fx_date))
                r.cell(_fmt_de_eur(inc.gross_eur) if inc.gross_eur > 0 else "-")
                r.cell(_fmt_de_eur(inc.foreign_wht_eur) if inc.foreign_wht_eur > 0 else "-")

            tot_inc_eur = (
                totals["dividends_eur"] + totals["interest_eur"] + totals["vorabpauschale_eur"]
            )
            tr = table.row(style=tot_style)
            tr.cell(
                _safe(f"GESAMTSUMME DIVIDENDEN, ZINSEN & QUELLENSTEUER {tax_year}"),
                colspan=8,
            )
            tr.cell(_fmt_de_eur(tot_inc_eur))
            tr.cell(_fmt_de_eur(totals["foreign_tax_eur"]))

    return bytes(pdf.output())

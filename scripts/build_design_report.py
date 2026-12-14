"""Export the security design and coverage matrix with optional ReportLab."""
from pathlib import Path
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, TableStyle

DOCS = Path(__file__).resolve().parent.parent / 'docs'
INK = colors.HexColor('#30251F')
ACCENT = colors.HexColor('#80563B')
PAPER = colors.HexColor('#F7F0E8')
LINE = colors.HexColor('#E3D5C8')
MUTED = colors.HexColor('#6D5C51')
WIDTH, HEIGHT = A4

STYLES = {
    'title': ParagraphStyle('Cover', fontName='Times-Bold', fontSize=38, leading=42, textColor=INK),
    'subtitle': ParagraphStyle('Subtitle', fontName='Helvetica', fontSize=15, leading=21,
                               spaceAfter=13, textColor=ACCENT),
    'heading': ParagraphStyle('Heading', fontName='Times-Bold', fontSize=28, leading=32,
                              spaceAfter=24, textColor=INK),
    'label': ParagraphStyle('Label', fontName='Helvetica-Bold', fontSize=9, leading=14,
                            spaceAfter=9, textColor=ACCENT),
    'body': ParagraphStyle('Text', fontName='Helvetica', fontSize=12, leading=18, alignment=TA_LEFT,
                           spaceAfter=15, textColor=INK),
    'table': ParagraphStyle('Table', fontName='Helvetica', fontSize=8.2, leading=10.7, textColor=INK),
    'cell_header': ParagraphStyle('TableHead', fontName='Helvetica-Bold', fontSize=8.2,
                                  leading=11, textColor=colors.white),
}


def paragraph(text, style='body'):
    text = text.replace('–', '-').replace('—', '-').replace('→', ' to ')
    text = re.sub(r'\[([^\]]+)\]\([^)]*\)', r'\1', text)
    text = escape(text.replace('**', '\x01').replace('`', '\x02'))
    text = re.sub(r'\x01(.*?)\x01', r'<b>\1</b>', text)
    text = re.sub(r'\x02(.*?)\x02', r'<font name="Courier">\1</font>', text)
    return Paragraph(text.replace('\n', '<br/>'), STYLES[style])


def chrome(canvas, document):
    canvas.saveState()
    canvas.setFillColor(PAPER)
    canvas.rect(0, HEIGHT - 62, WIDTH, 62, fill=1, stroke=0)
    canvas.setFillColor(ACCENT)
    canvas.rect(42, HEIGHT - 45, 15, 4, fill=1, stroke=0)
    canvas.setFillColor(INK)
    canvas.setFont('Helvetica-Bold', 9)
    canvas.drawString(66, HEIGHT - 45, 'SECURESHOP CAFÉ')
    canvas.setFillColor(MUTED)
    canvas.setFont('Helvetica', 9)
    canvas.drawRightString(WIDTH - 43, HEIGHT - 45, 'CET431  /  SECURITY DESIGN')
    canvas.setStrokeColor(LINE)
    canvas.line(43, 44, WIDTH - 43, 44)
    canvas.drawString(43, 28, 'Blue Team  •  Fall 2026')
    canvas.drawRightString(WIDTH - 43, 28, str(document.page))
    canvas.restoreState()


def report_sections(text):
    groups = text.split('\n### ')
    blocks = [paragraph('SecureShop Café', 'title'), Spacer(1, 9),
              paragraph('Blue Team security design report', 'subtitle'),
              paragraph('PHASE 1 AND PHASE 2  /  FALL 2026', 'label'), Spacer(1, 20)]
    for index, section in enumerate(groups[1:]):
        heading, _, body = section.partition('\n')
        number, _, title = heading.partition(' | ')
        if number == 'Appendix':
            break
        if index:
            blocks.append(PageBreak())
        blocks.extend((paragraph('DESIGN  /  ' + number, 'label'), paragraph(title, 'heading')))
        blocks.extend(paragraph(item.strip()) for item in body.strip().split('\n\n') if item.strip())
    return blocks


def coverage_table(text):
    rows = [[cell.strip() for cell in line.strip().strip('|').split('|')]
            for line in text.splitlines() if line.startswith('|') and not line.startswith('|---')]
    columns = [('Topic / Feature', 0, 2), ('Threat / Cause', 1, 3),
               ('Defense / Code', 4, 5), ('Observed result / Status', 9, 10)]
    content = [[paragraph(label, 'cell_header') for label, _, _ in columns]]
    for row in rows[1:]:
        if len(row) != 11:
            raise ValueError('A coverage row is missing one or more required fields.')
        content.append([paragraph(row[first] + '\n' + row[second], 'table')
                        for _, first, second in columns])
    table = LongTable(content, colWidths=[99, 102, 143, 156], repeatRows=1, hAlign='LEFT')
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), ACCENT),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, PAPER]),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ('LINEBELOW', (0, 0), (-1, -1), 0.35, LINE),
    ]))
    return table


def main():
    text = (DOCS / 'SECURITY_DESIGN_BLUE_TEAM.md').read_text()
    coverage = (DOCS / 'SECURITY_COVERAGE.md').read_text()
    document = SimpleDocTemplate(str(DOCS / 'SECURITY_DESIGN_BLUE_TEAM.pdf'),
                                 pagesize=A4, leftMargin=43, rightMargin=43, topMargin=81,
                                 bottomMargin=58, title='SecureShop Café | Blue Team Security Design',
                                 author='SecureShop Café Blue Team', allowSplitting=True)
    blocks = report_sections(text)
    blocks.extend([PageBreak(), paragraph('APPENDIX', 'label'),
                   paragraph('Security coverage matrix', 'heading'),
                   paragraph('The editable matrix includes named tests and evidence paths. No current paired naive runs were recorded.'),
                   coverage_table(coverage)])
    document.build(blocks, onFirstPage=chrome, onLaterPages=chrome)


if __name__ == '__main__':
    main()

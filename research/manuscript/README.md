# Rebuild the preliminary manuscript

The editable files are manuscript.tex, references.bib and windows-timing.pdf. Download the LaTeX archive from the [IEEE Access author instructions](https://ieeeaccess.ieee.org/authors/preparing-your-article/) and place those three files in the extracted template directory. The initial build used the May 13, 2026 distribution. Use a pdfLaTeX distribution with cite, xurl, booktabs, tools and the standard Times and Courier packages. The draft footer replaces the template's sample publication volume.

    latexmk -pdf -halt-on-error -interaction=nonstopmode manuscript.tex

The chart can be regenerated from results/windows-summary.json using results/plot_windows.py with Python 3.10+ and ReportLab. The raw timings and summary are included in the research artifact.

The IEEE Access template, font files and trademarks come from IEEE's distribution. This bundle contains the authored manuscript files and the compiled draft. Separate manuscript deposit and license settings are subject to the venue's and author's terms. The Windows PQC Readiness software is released under MIT.

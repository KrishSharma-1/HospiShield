export function exportToCsv(filename: string, headers: string[], rows: Array<Array<string | number | boolean | null | undefined>>): void {
  const escape = (val: string | number | boolean | null | undefined): string => {
    const str = val === null || val === undefined ? '' : String(val);
    if (str.includes(',') || str.includes('"') || str.includes('\n')) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  };
  const csv = [headers.map(escape).join(','), ...rows.map((r) => r.map(escape).join(','))].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function exportToPrintablePdf(
  title: string,
  headers: string[],
  rows: Array<Array<string | number | boolean | null | undefined>>
): void {
  const win = window.open('', '_blank', 'width=1000,height=700');
  if (!win) {
    window.print();
    return;
  }
  const esc = (v: string | number | boolean | null | undefined) =>
    String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  const thead = `<tr>${headers.map((h) => `<th style="border:1px solid #cbd5e1;padding:6px;text-align:left;background:#f1f5f9;">${esc(h)}</th>`).join('')}</tr>`;
  const tbody = rows
    .map(
      (r) =>
        `<tr>${r.map((c) => `<td style="border:1px solid #cbd5e1;padding:6px;font-size:12px;">${esc(c)}</td>`).join('')}</tr>`
    )
    .join('');
  win.document.write(
    `<!doctype html><html><head><title>${esc(title)}</title></head><body style="font-family:sans-serif;padding:24px;">
    <h2>HospitalShield — ${esc(title)}</h2>
    <p style="font-size:12px;color:#475569;">Generated ${new Date().toLocaleString()} (Synthetic Prototype Data)</p>
    <table style="border-collapse:collapse;width:100%;">${thead}${tbody}</table>
    <script>window.onload = function() { window.print(); };</script>
    </body></html>`
  );
  win.document.close();
}

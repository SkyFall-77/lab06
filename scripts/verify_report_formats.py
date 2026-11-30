#!/usr/bin/env python3
"""Проверка чтения реальных XLSX/ODT и их соответствия Trivy JSON."""
from collections import Counter
from pathlib import Path
from openpyxl import load_workbook
from odf import teletype
from odf.opendocument import load
from report_evidence import REPORTS, load_findings


def verify():
    output=[]
    for folder in (REPORTS,REPORTS/'after'):
        for item,_,findings in load_findings(folder):
            stem=Path(item['json']).stem
            book=load_workbook(folder/'xlsx'/(stem+'.xlsx'),read_only=True)
            try: rows=list(book.active.iter_rows(values_only=True))[1:]
            finally: book.close()
            expected=Counter(str(v.get('VulnerabilityID') or '') for _,v in findings)
            if len(rows)!=len(findings) or Counter(str(r[4] or '') for r in rows)!=expected:
                raise ValueError('XLSX не соответствует JSON: '+stem)
            text=teletype.extractText(load(str(folder/'odt'/(stem+'.odt'))).text)
            if any(key and key not in text for key in expected): raise ValueError('В ODT отсутствуют ID: '+stem)
            output.append(['до' if folder==REPORTS else 'после',item['image'],len(rows),'XLSX/ODT прочитаны; ID сверены'])
    return output


if __name__=='__main__':
    for row in verify(): print(' | '.join(map(str,row)))

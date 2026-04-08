from flask import Flask, render_template, request, send_file
from main import crawl_website, write_pdf_report, PAYLOADS  # Import your scan logic and payloads

app = Flask(__name__)

@app.route('/', methods=['GET', 'POST'])
def index():
    report_ready = False
    scan_summary = None
    if request.method == 'POST':
        scanned_url = request.form['url']
        results = crawl_website(scanned_url)
        write_pdf_report(results)
        report_ready = True
        scan_summary = {
            "scanned_url": scanned_url,
            "num_pages": len(set([r['url'] for r in results])),
            "num_forms": len(set((r['url'], r['form_action']) for r in results)),
            "num_vulnerable": sum(1 for r in results if r['vulnerable']),
        }
    return render_template('index.html', report_ready=report_ready, scan_summary=scan_summary)

@app.route('/report')
def report():
    return send_file('scan_report.pdf', as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)

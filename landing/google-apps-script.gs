/** ColdCloud contact form -> Google Sheets
 * 1. Create a Google Sheet and copy its spreadsheet ID from the URL.
 * 2. Replace SPREADSHEET_ID below.
 * 3. In Apps Script, deploy as a Web app, executing as you, accessible to Anyone.
 */
const SPREADSHEET_ID = '1T63DfWrx0ZxNKtSPvZ0wysVLbrit1dDo9IU6RAlT2Eo';
const SHEET_NAME = 'Leads';

function doPost(e) {
  try {
    const data = JSON.parse((e && e.postData && e.postData.contents) || '{}');
    // Honeypot: silently ignore automated form submissions.
    if (data.fax_number) return json_({ ok: true });

    const required = ['name', 'email', 'company', 'message'];
    for (const key of required) {
      if (!String(data[key] || '').trim()) {
        return json_({ ok: false, error: 'Missing required field: ' + key });
      }
    }

    const ss = SpreadsheetApp.openById(SPREADSHEET_ID);
    let sheet = ss.getSheetByName(SHEET_NAME);
    if (!sheet) {
      sheet = ss.insertSheet(SHEET_NAME);
      sheet.appendRow(['Submitted at', 'Full name', 'Work email', 'Company', 'Website', 'Message']);
      sheet.setFrozenRows(1);
    }

    sheet.appendRow([
      new Date(),
      clean_(data.name),
      clean_(data.email),
      clean_(data.company),
      clean_(data.website),
      clean_(data.message)
    ]);
    return json_({ ok: true });
  } catch (err) {
    console.error(err);
    return json_({ ok: false, error: 'Submission failed' });
  }
}

function clean_(value) {
  // Prevent spreadsheet formula injection.
  const text = String(value || '').trim();
  return /^[=+@\-]/.test(text) ? "'" + text : text;
}

function json_(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

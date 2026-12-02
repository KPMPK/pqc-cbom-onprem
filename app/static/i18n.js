/* Shared Thai/English UI and report translation. Explanatory evidence text is
 * translated for display; observed values, URLs, headers and config stay
 * verbatim so changing language cannot alter an assessment record. */
(function () {
  "use strict";

  var KEY = "wss-language";
  var language = "en";
  var originalText = new WeakMap();
  var originalAttrs = new WeakMap();
  var observer;

  var EN = {
    "FQDN ไม่ถูกต้อง": "Invalid FQDN",
    "Recon service API ตอบข้อผิดพลาด HTTP ": "Recon service API returned HTTP error ",
    "Safe Assessment รับเฉพาะ HTTPS URI เช่น https://www.example.com/page": "Safe Assessment only accepts HTTPS URIs, e.g., https://www.example.com/page",
    "URI ต้องมี public FQDN": "URI must contain a public FQDN",
    "URI มี control character ที่ไม่อนุญาต": "URI contains an unpermitted control character",
    "URI ยาวเกินขอบเขตที่อนุญาต": "URI exceeds the permitted length",
    "domain นี้มีงานกำลังดำเนินการ กรุณาลองใหม่ภายหลัง": "This domain has an ongoing job. Please try again later.",
    "API Key หมดอายุ 30 วันแล้ว กรุณาตั้งค่าใหม่": "API Key has expired after 30 days. Please reconfigure.",
    "Recon service ไม่สำเร็จ": "Recon service failed",
    "บัญชีนี้ไม่มีสิทธิ์เริ่ม Recon": "This account does not have permission to start Recon",
    "ประมวลผลงาน Recon service ไม่สำเร็จ กรุณาติดต่อผู้ดูแล": "Failed to process Recon service job. Please contact an administrator.",
    "ยังไม่ได้ตั้งค่า API Key หรือ API Key หมดอายุ กรุณาตั้งค่าใหม่": "API Key is not configured or has expired. Please configure a new one.",
    "หมดเวลารอผล Recon service (2 ชั่วโมง) กรุณาตรวจงานกับผู้ดูแล": "Timed out waiting for Recon service result (2 hours). Please check the job with an administrator.",
    "กรุณากรอกเฉพาะ FQDN เช่น www.example.com โดยไม่ใส่ protocol, port หรือ path": "Please enter only an FQDN, e.g., www.example.com, without protocol, port, or path",
    "กรุณาตัด fragment (#...) ออกจาก URI เพราะ browser จะไม่ส่งส่วนนี้ไปยัง server": "Please remove the fragment (#...) from the URI because browsers do not send this part to the server",
    "กรุณายืนยันว่ามีสิทธิ์ตรวจ domain นี้": "Please confirm you have authorization to scan this domain",
    "กรุณารอ 1 ชั่วโมงก่อนส่ง domain เดิมซ้ำ": "Please wait 1 hour before resubmitting the same domain",
    "กรุณาระบุ domain เช่น example.go.th โดยไม่ใส่ URL หรือ IP": "Please specify a domain, e.g., example.go.th, without a URL or IP",
    "งาน Recon นี้กำลังถูกลบ": "This Recon job is being deleted",
    "ติดต่อ Recon service ไม่สำเร็จ กรุณาลองใหม่ภายหลัง": "Failed to contact Recon service. Please try again later.",
    "ปฏิเสธการตรวจ: DNS ตอบกลับเป็น private, reserved หรือ non-global IP": "Scan rejected: DNS returned a private, reserved, or non-global IP",
    "ผลลัพธ์ Recon service ใหญ่เกินขนาดที่รองรับ": "Recon service result exceeds supported size",
    "พบ child assets เกิน 50 รายการ กรุณาติดต่อผู้ดูแล": "Found over 50 child assets. Please contact an administrator.",
    "มีงานกำลังดำเนินการ กรุณารอให้งานเสร็จก่อน": "There is an ongoing job. Please wait for it to finish.",
    "รหัสงาน Recon ไม่ถูกต้อง": "Invalid Recon job ID",
    "รูปแบบ FQDN ไม่ถูกต้องหรือไม่ใช่ public domain": "Invalid FQDN format or not a public domain",
    "รูปแบบ URI หรือ port ไม่ถูกต้อง": "Invalid URI or port format",
    "รูปแบบ domain ไม่ถูกต้อง": "Invalid domain format",
    "รูปแบบผลลัพธ์ Recon service ไม่ถูกต้อง": "Invalid Recon service result format",
    "ลบไม่ได้ เพราะ Recon service asset นี้เชื่อมกับงานของผู้ใช้อื่น": "Cannot delete because this Recon service asset is linked to another user's job",
    "อนุญาตเฉพาะ HTTPS port 443": "Only HTTPS port 443 is allowed",
    "เกินจำนวนงานที่อนุญาต: 3 งานต่อชั่วโมง / 10 งานต่อวัน": "Job limit exceeded: 3 jobs per hour / 10 jobs per day",
    "ไม่พบ IP address ของ FQDN": "IP address of FQDN not found",
    "ไม่พบ asset ของ domain นี้ใน Recon service": "Asset for this domain not found in Recon service",
    "ไม่พบงาน Recon นี้": "Recon job not found",
    "ไม่รองรับ IP address": "IP addresses are not supported",
    "ไม่สามารถตรวจ certificate ได้": "Unable to verify certificate",
    "ไม่อนุญาต URI ที่มี username หรือ password": "URIs containing username or password are not allowed",
    "ไม่อนุญาตให้ตรวจ internal/reserved domain": "Scanning internal/reserved domains is not allowed",
    "ค้นหา sub domain": "Discover subdomains",
    "ลบงาน Recon": "Delete Recon job",
    "กำลังลบ": "Deleting",
    "ไม่พบ Asset — สแกนใหม่เลย": "Asset not found — scan now",
    "แสดง / ซ่อนผล · ": "Show / hide results · ",
    "กำลังสร้าง Recon ใหม่": "Creating a new Recon scan",
    "กำลังส่งงาน Rescan": "Submitting Recon rescan",
    "รับงาน Rescan แล้ว ระบบจะติดตามผลให้อัตโนมัติ": "Rescan accepted. Results will update automatically.",
    "กำลังลบงาน Recon และ Recon service asset": "Deleting the Recon job and Recon service asset",
    "ลบงาน Recon และ Recon service asset แล้ว": "Recon job and Recon service asset deleted.",
    "ลบงาน Recon แล้ว": "Recon job deleted.",
    "ทำ Assessment ต่อ": "Continue to Assessment",
    "ดึงผลเดิมจาก Recon service": "Fetch existing Recon service results",
    "ผลรอบนี้ปิด Subdomain discovery ไว้ จึงอาจค้นหา subdomain ได้ไม่ครบ": "Subdomain discovery was disabled for this run; results may not include all subdomains.",
    "รอผล Recon service": "Waiting for Recon service results",
    "ค้นหา Subdomain / Services": "Discover Subdomains / Services",
    "ค้นหา hostname และ services บน port 80/443 ผ่าน Recon service รายการที่ค้นพบอาจไม่ครอบคลุมทุก subdomain": "Discover hostnames and services on port 443 with Recon service. Results may not include every subdomain.",
    "Domain ที่ได้รับอนุญาตให้ตรวจ": "Authorized domain",
    "เริ่ม Recon": "Start Recon",
    "ฉันมีสิทธิ์ให้ Recon service ค้นหา domain และ subdomain นี้": "I am authorized to let Recon service discover this domain and its subdomains.",
    "ผล Recon ยังไม่ใช่ผลตรวจ TLS/PQC": "Recon results do not assess TLS/PQC.",
    "งาน Recon ของฉัน": "My Recon jobs",
    "รีเฟรช": "Refresh",
    "รอเริ่ม": "Queued",
    "กำลังส่งงาน": "Submitting",
    "กำลังค้นหา": "Discovering",
    "เสร็จแล้ว": "Completed",
    "ไม่สำเร็จ": "Failed",
    "ยังไม่มีงาน Recon": "No Recon jobs yet",
    "จำนวน hostname": "Hostnames",
    "จำนวน services": "Services",
    "ไม่พบ hostname/services ในขอบเขต domain นี้": "No hostnames/services found within this domain.",
    "ยังไม่ได้ตั้งค่า Recon service API key บน server": "The Recon service API key has not been configured on the server.",
    "กำลังส่งคำขอ Recon": "Submitting Recon request",
    "แสดงงานเดิมหรือผลล่าสุดภายใน 24 ชั่วโมง": "Showing the existing job or cached results from the last 24 hours.",
    "รับงานแล้ว ระบบจะติดตามผลให้อัตโนมัติ": "Job accepted. Results will update automatically.",

    "ผลตรวจบางส่วน: Certificate ตรวจสอบไม่ผ่าน จึงไม่ได้ตรวจ HTTP headers, redirects, HTML และ Web infrastructure": "Partial report: certificate verification failed, so HTTP headers, redirects, HTML, and web infrastructure were not assessed.",
    "ไม่ได้ตรวจ": "Not assessed", "ตรวจสอบไม่ผ่าน": "Verification failed",
    "ไม่ผ่าน": "Failed", "ผ่าน": "Passed",
    "ตรวจสอบใบรับรองไม่ผ่าน": "Certificate verification failed",
    "สาเหตุที่ไม่ผ่าน": "Failure reason",
    "Certificate chain ไม่ครบถ้วน (ขาด Intermediate Certificate)": "Incomplete certificate chain (missing intermediate certificate)",
    "Certificate chain ไม่ครบถ้วน: ขาด Intermediate Certificate": "Incomplete certificate chain: missing intermediate certificate",
    "Certificate หมดอายุแล้ว": "Certificate has expired",
    "Certificate ยังไม่ถึงกำหนดใช้งาน": "Certificate is not yet valid",
    "Certificate ยังไม่ถึงกำหนดเริ่มต้นใช้งาน": "Certificate is not yet valid",
    "เป็น Self-signed Certificate": "Self-signed certificate",
    "เป็น Self-signed Certificate หรือใช้ CA ภายในที่ระบบไม่ไว้วางใจ": "Self-signed certificate or untrusted private CA",
    "ชื่อโดเมนไม่ตรงกับใบรับรอง": "Hostname mismatch",
    "ชื่อโดเมนไม่ตรงกับใบรับรอง (Hostname Mismatch)": "Hostname mismatch",
    "Certificate ถูกเพิกถอนแล้ว": "Certificate revoked",
    "Certificate ถูกเพิกถอน (Revoked)": "Certificate revoked",
    "ไม่สามารถตรวจสอบลายเซ็นของ Certificate ได้": "Unable to verify certificate signature",
    "ผู้ออกใบรับรอง (Issuer)": "Issuer",
    "ชื่อในใบรับรอง (Subject)": "Subject",
    "วันหมดอายุ": "Expiry date",
    "การตรวจ HTTP headers, redirects และ HTML ถูกข้าม เพราะไม่สามารถยืนยันตัวตน TLS ของเว็บไซต์ได้": "HTTP headers, redirects, and HTML were skipped because the site's TLS identity could not be verified.",
    "ตรวจสอบ Certificate chain และติดตั้ง intermediate certificate ให้ครบ รวมถึงตรวจวันหมดอายุ": "Check the certificate chain, install all required intermediate certificates, and verify the expiry date.",
    "โหมดสว่าง": "Light mode", "โหมดมืด": "Dark mode",
    "☀ โหมดสว่าง": "☀ Light mode", "☾ โหมดมืด": "☾ Dark mode",
    "การประเมิน": "Assessment", "เริ่ม Assessment": "Start assessment",
    "รายงาน PQC": "PQC Report",
    "ดูรายงาน PQC ฉบับเต็ม →": "View Full PQC Report →",
    "ดูรายงาน PQC เต็มรูปแบบ →": "View Full PQC Report →",
    "พิมพ์รายงาน PQC": "Print PQC Report",
    "← กลับไปผล Assessment หลัก": "← Back to Assessment Report",
    "เอกสาร สกมช. (PDF)": "NCSA Guidelines (PDF)",
    "รายงานความพร้อมสำหรับยุคควอนตัม (PQC)": "Post-Quantum Cryptography Readiness Report (PQC)",
    "ประวัติ Assessment": "Scan history", "เปรียบเทียบผล": "Compare results",
    "อ้างอิง": "References", "มาตรฐาน WSS": "WSS standard", "มาตรฐาน DGA": "DGA standard",
    "ดูใน PDF (พร้อมไฮไลต์สีเหลือง)": "View in PDF (Highlighted)",
    "เปิด PDF ต้นฉบับ": "Open original PDF",
    "เปิด PDF ในแท็บใหม่": "Open PDF in new tab",
    "ไฮไลต์สีเหลืองทำงาน": "Yellow highlight active",
    "เลื่อนไปจุดไฮไลต์": "Scroll to highlight",
    "หน้าเอกสารทางการ (ไฮไลต์)": "Official standard (Highlighted)",
    "หน้า PDF ต้นฉบับ (ไฮไลต์)": "Original PDF page (Highlighted)",
    "พรีวิวไฟล์ PDF จริง": "Original PDF preview",
    "ต้นฉบับจาก DGA": "Official DGA source",
    "กำลังตรวจสอบสิทธิ์…": "Checking access…", "เมนู": "Menu", "ออกจากระบบ": "Sign out",
    "ชื่อบริษัท / หน่วยงาน": "Company / organization", "เลือกบริษัทหรือหน่วยงาน": "Select company or organization",
    "ขออนุมัติเข้าใช้งาน": "Request access", "ระบบจะส่งชื่อบัญชี Google และชื่อหน่วยงานให้ผู้ดูแลพิจารณาอนุมัติ": "Your Google account and organization will be sent to an administrator for approval.",
    "HTTPS URI ของหน้าที่ได้รับอนุญาตให้ตรวจ": "Authorized HTTPS URI to assess",
    "นำเข้า JSON": "Import JSON", "กำลังตรวจแบบ Safe Mode — อาจใช้เวลา 10–30 วินาที": "Running a Safe Mode assessment — this may take 10–30 seconds",
    "Safe mode · HTTPS port 443 · ตรวจเฉพาะ URI ที่ระบุ · หรือกดนำเข้า JSON เพื่อเปิดรายงานเดิม": "Safe mode · HTTPS port 443 · Assesses only the specified URI · Or click Import JSON to open an existing report",
    "ประวัติแยกตามบัญชีผู้ใช้ · ไม่บันทึก query string ของ URI และค่าใน Cookie · เลือก 2 รายการเพื่อเปรียบเทียบผลข้ามเวลา": "History is partitioned by user account · URI query strings and cookie values are not stored · Select 2 items to compare results over time",
    "มาตรฐานเว็บไซต์ภาครัฐ เวอร์ชัน 3.0": "Government Website Standard, Version 3.0",
    "เปิด PDF มาตรฐาน DGA": "Open DGA standard PDF", "ความสัมพันธ์กับมาตรฐาน WSS": "Relationship to the WSS standard",
    "มาตรฐานเว็บไซต์ภาครัฐของสำนักงานพัฒนารัฐบาลดิจิทัล (องค์การมหาชน) ใช้เป็นแนวทางพัฒนาเว็บไซต์ภาครัฐให้มีคุณภาพ เข้าถึงได้ และให้บริการประชาชนได้อย่างเหมาะสม": "The Government Website Standard by the Digital Government Development Agency (Public Organization) serves as a guideline for developing public sector websites that are high quality, accessible, and properly serve citizens.",
    "WSS ข้อ 5.6.4 กำหนดให้เว็บไซต์หน่วยงานภาครัฐดำเนินการตามมาตรฐานเว็บไซต์ภาครัฐ เวอร์ชัน 3.0 ในหัวข้อความมั่นคงปลอดภัยสำหรับเว็บไซต์ จึงมีการนำข้อกำหนด DGA มาแสดงประกอบผล Assessment ในรายการที่เกี่ยวข้อง": "WSS clause 5.6.4 specifies that government agency websites must comply with the Government Website Standard Version 3.0 regarding website security. Therefore, relevant DGA requirements are presented alongside assessment findings where applicable.",
    "DGA ข้อ 9.1 (1):": "DGA clause 9.1 (1):",
    "ใช้ HTTPS และการเข้ารหัส TLS โดยยกตัวอย่าง TLS 1.3": "Use HTTPS and TLS encryption, citing TLS 1.3 as an example.",
    "DGA ข้อ 9.1 (3):": "DGA clause 9.1 (3):",
    "เก็บรักษาข้อมูลจราจรทางคอมพิวเตอร์ให้เป็นไปตามกฎหมาย": "Retain computer traffic data in compliance with applicable law.",
    "DGA ข้อ 9.2 (5):": "DGA clause 9.2 (5):",
    "กำหนด Session timeout และส่ง Session ID ผ่านช่องทางที่เข้ารหัส": "Configure session timeout and transmit session IDs through encrypted channels.",
    "ข้อกำหนด DGA ใช้กับเว็บไซต์หน่วยงานภาครัฐตามขอบเขตที่กำหนด โดย PDF ต้นฉบับเป็นเอกสารอ้างอิงหลัก": "DGA requirements apply to government agency websites within the defined scope; the official PDF serves as the primary reference document.",
    "WSS คืออะไร": "What is WSS?", "เปิด PDF มาตรฐาน WSS": "Open WSS standard PDF",
    "Website Security Standard (WSS) คือมาตรฐานการรักษาความมั่นคงปลอดภัยสำหรับเว็บไซต์ของ สกมช. ครอบคลุมการกำกับดูแล ความเสี่ยง การป้องกัน การตรวจจับ การตอบสนอง และการฟื้นฟู เครื่องมือนี้ตรวจได้เฉพาะหลักฐานภายนอกบางส่วน ส่วนข้อด้านกระบวนการต้องตรวจเอกสารและ configuration เพิ่มเติม": "The Website Security Standard (WSS) is the security standard for websites established by the NCSA. It covers governance, risk, protection, detection, response, and recovery. This tool can only verify partial external evidence; process-related requirements require additional document and configuration review.",
    "ประวัติ Assessment ของฉัน": "My scan history", "กำลังโหลดประวัติ…": "Loading history…",
    "เปรียบเทียบที่เลือก": "Compare selected", "นำเข้า Report (JSON)": "Import report (JSON)", "รีเฟรช": "Refresh",
    "เทียบ": "Compare", "เวลา": "Time", "ผล": "Result", "จัดการ": "Actions", "โหลดเพิ่ม": "Load more",
    "ผ่าน / ข้อที่อยู่ในรายงาน": "Passed / requirements in report",
    "ผลนี้เป็นการสังเกตจากภายนอก ไม่ใช่ VA/PT และยังต้องตรวจหลักฐานภายในก่อนสรุป Compliance": "This is an external observation, not VA/PT. Internal evidence is still required before concluding compliance.",
    "ผลตรวจอัตโนมัติ": "Automated results", "ต้องตรวจหลักฐาน": "Evidence required", "ทั้งหมด": "All",
    "ระดับข้อกำหนด": "Requirement level", "บังคับ": "Mandatory", "ควรทำ": "Recommended", "ทางเลือก": "Optional",
    "ผ่าน": "Pass", "ไม่ผ่าน": "Fail", "ต้องแก้ไข": "Action required", "ข้อแนะนำ": "Recommendations",
    "ควรปรับปรุง": "Improvement advised", "ตรวจหลักฐาน": "Review evidence", "ต้องใช้เอกสาร": "Documents required",
    "หลักฐาน:": "Evidence:", "เหตุผลและความเสี่ยง:": "Rationale and risk:", "แนะนำ:": "Recommendation:", "หมายเหตุ:": "Note:",
    "มีหลักฐานแล้ว": "Evidence available", "คัดลอก": "Copy", "คัดลอกแล้ว": "Copied",
    "เอกสารอ้างอิง:": "Documentation:", "ข้อควรระวัง:": "Caution:", "ขอบเขต:": "Scope:",
    "บทสรุปสำหรับผู้บริหาร": "Executive summary", "ระดับความเร่งด่วน": "Priority level",
    "ประเด็นที่ควรดำเนินการก่อน": "Priority actions", "Compliance ตามระดับข้อกำหนด": "Compliance by requirement level",
    "ภาพรวมทางเทคนิค": "Technical overview", "ขอบเขตและข้อจำกัด": "Scope and limitations",
    "สูง": "High", "ปานกลางถึงสูง": "Medium to high", "ปานกลาง": "Medium", "ต่ำจากผลตรวจอัตโนมัติ": "Low based on automated checks",
    "เข้าสู่ระบบ": "Sign in", "กรุณาอ่านและยอมรับเงื่อนไขก่อนดำเนินการ": "Please read and accept the terms before continuing",
    "เงื่อนไขการใช้งาน": "Terms of use", "เข้าสู่ระบบด้วย Google": "Sign in with Google",
    "รองรับเฉพาะ Google Workspace ที่ได้รับอนุญาต": "Only authorized Google Workspace accounts are supported",
    "ผู้ใช้ใหม่จะรอการอนุมัติจากผู้ดูแลระบบ": "New users require administrator approval", "สงวนสิทธิ์": "All rights reserved",
    "ระบบตรวจสอบความปลอดภัยเว็บไซต์ ตามมาตรฐานการรักษาความมั่นคงปลอดภัย สำหรับเว็บไซต์ Web Security Standard NCSA": "Website security assessment based on the NCSA Web Security Standard.",
    "กรุณาอ่านและยอมรับเงื่อนไขก่อนดำเนินการ": "Please read and accept the terms before continuing",
    "ระบบนี้จัดทำขึ้นเพื่อ": "This system is provided to", "ตรวจสอบความปลอดภัยพื้นฐาน": "assess baseline security",
    "ของเว็บไซต์ ที่ผู้ใช้มีสิทธิ์ดูแลหรือได้รับอนุญาตให้ดำเนินการตรวจสอบอย่างชัดแจ้งเท่านั้น": "of websites that the user owns, administers, or has explicit authorization to assess.",
    "ระบบนี้": "This system is", "ไม่ใช่เครื่องมือโจมตี": "not an attack tool",
    "(VA/PT) และไม่อนุญาตให้ใช้งานเพื่อ เจาะระบบ รบกวนการทำงาน หรือก่อให้เกิดความเสียหายต่อระบบของผู้อื่นโดยไม่ได้รับอนุญาต": "(VA/PT) and must not be used to compromise, disrupt, or damage systems without authorization.",
    "ผู้พัฒนาและผู้ให้บริการ": "The developers and service providers", "ไม่มีส่วนรับผิดชอบ": "are not responsible",
    "ต่อการกระทำใดๆ ที่เกินขอบเขตวัตถุประสงค์ข้างต้น ผู้ใช้รับผิดชอบต่อการกระทำของตนเองทั้งสิ้น": "for actions outside the purpose above. Users remain solely responsible for their actions.",
    "ข้าพเจ้าได้อ่าน เข้าใจ และยอมรับเงื่อนไขข้างต้นทุกประการ และรับรองว่าจะใช้ระบบนี้เพื่อวัตถุประสงค์ที่ได้รับอนุญาตเท่านั้น": "I have read, understood, and accepted these terms, and confirm that I will use this system only for authorized purposes.",
    "บัญชีผู้ดูแลระบบเป็น local account และแยกจาก Google SSO": "The administrator uses a local account separate from Google SSO.",
    "คำขอและสิทธิ์เข้าใช้งาน": "Access requests and permissions", "บริษัท / หน่วยงาน": "Company / organization",
    "ขออนุมัติเมื่อ": "Requested at", "เข้าใช้ล่าสุด": "Last access", "อนุมัติโดย": "Approved by",
    "รายการล่าสุดสูงสุด 200 รายการ": "Latest 200 records", "ระยะเวลา": "Duration",
    "สรุปเว็บไซต์ที่ตรวจ แยกตารางและกราฟตามหน่วยงาน": "Assessed websites, tables and charts grouped by organization",
    "เมนูผู้ดูแล": "Admin menu", "ลบ": "Delete", "ดูรายงาน": "View report", "ปิด": "Close",
    "เว็บไซต์": "Website", "จำนวนครั้ง": "Scans", "ผู้ใช้งาน": "Users", "สแกนล่าสุด": "Latest scan",
    "ครั้งทั้งหมด": "Total scans", "ยังไม่ระบุ": "Not specified", "ยังไม่มีผู้ใช้ SSO": "No SSO users yet",
    "ยังไม่มีประวัติ Assessment": "No scan history", "ยังไม่มีข้อมูลการสแกน": "No scan data",
    "ประวัติการตรวจ PQC และ CBOM จัดกลุ่มตาม Domain": "PQC and CBOM scan history grouped by domain",
    "ประวัติการค้นหา Subdomain ของ PQC แยกตามผู้ใช้": "PQC subdomain discovery history by user",
    "ค้นหา Domain, Email หรือหน่วยงาน...": "Search domain, email, or organization...",
    "User / หน่วยงาน": "User / Organization",
    "อัปเดตล่าสุด": "Last updated",
    "เวลาที่สแกน": "Scanned at",
    "ยังไม่มีประวัติการตรวจ PQC Asset Inventory": "No PQC Asset Inventory history yet",
    "ไม่พบรายการ PQC Asset Inventory": "No matching PQC Asset Inventory records",
    "ยังไม่มีประวัติ PQC Discovery Jobs": "No PQC Discovery Jobs history yet",
    "ไม่พบรายการ PQC Discovery Jobs": "No matching PQC Discovery Jobs"
    ,"บัญชีนี้ถูกระงับ กรุณาติดต่อผู้ดูแลระบบ": "This account is suspended. Please contact an administrator.",
    "กรุณาระบุบริษัทหรือหน่วยงาน แล้วกดขออนุมัติเข้าใช้งาน": "Select your company or organization, then request access.",
    "ส่งคำขอแล้ว ขณะนี้กำลังรอผู้ดูแลอนุมัติก่อนเริ่ม Assessment": "Your request was submitted. Please wait for administrator approval before starting an assessment.",
    "กรุณาส่งคำขออนุมัติเข้าใช้งาน": "Please submit an access request.",
    "ไม่พบข้อมูล Google SSO กรุณาเข้าสู่ระบบอีกครั้ง": "Google SSO information was not found. Please sign in again.",
    "ไม่พบข้อมูล Google SSO": "Google SSO information not found", "ตรวจไม่ได้": "Unavailable", "ไม่พบ": "Not found",
    "HTTP ปิด": "HTTP disabled", "HTTP ปฏิเสธ": "HTTP rejected", "HTTP เปิดอยู่": "HTTP available",
    "Redirect ไม่ใช่ HTTPS": "Redirect is not HTTPS", "สรุปไม่ได้": "Inconclusive",
    "ปิด HTTP": "HTTP disabled", "ปฏิเสธ HTTP": "HTTP rejected", "ให้บริการผ่าน HTTP": "HTTP available",
    "Redirect ยังเป็น HTTP": "Redirect is not HTTPS",
    "ตรวจอัตโนมัติ": "Automated check", "ยืนยันหลักฐาน": "Evidence confirmed",
    "ไม่พบจากภายนอก": "None detected externally", "ไม่ทราบ": "Unknown",
    "ตรวจสอบไม่ผ่าน": "Validation failed", "หมดอายุใน": "Expires in",
    "ไม่พบ Gap จากรายการตรวจอัตโนมัติ": "No gaps found from automated checks",
    "ยังต้องตรวจหลักฐานภายในและทบทวนขอบเขตที่เครื่องมือภายนอกมองไม่เห็น": "Internal evidence review is still required, including scope not visible to external tools.",
    "ควรตรวจสอบเพิ่มเติม": "Further review recommended",
    "ไม่มีรายการที่ตรงกับตัวกรองนี้": "No results match these filters.",
    "ผลนี้เป็นการสังเกตจากภายนอกแบบ low-impact ไม่ใช่ VA/PT และไม่ยืนยัน compliance ทั้งมาตรฐาน": "This is an external low-impact observation, not VA/PT, and does not certify standard compliance.",
    "ผลตรวจภายนอกแบบ low-impact ไม่ใช่ VA/PT หรือผลยืนยัน compliance": "External low-impact observation; not a VA/PT or compliance certification.",
    "ผลที่สังเกตได้ช่วยลดความเสี่ยงในขอบเขตของรายการตรวจนี้": "The observed result helps reduce risk within the scope of this check.",
    "ผลที่พบอาจเพิ่มโอกาสหรือผลกระทบจากเหตุการณ์ด้านความมั่นคงปลอดภัย จึงควรแก้ไข": "The findings may increase the likelihood or impact of security incidents and should be remediated.",
    "ยังไม่ใช่ข้อยืนยันว่าถูกโจมตี แต่การปรับปรุง control นี้จะช่วยลดพื้นที่และผลกระทบของการโจมตี": "This does not confirm an active compromise, but improving this control reduces attack surface and blast radius.",
    "การขาดหลักฐานทำให้ยังยืนยันไม่ได้ว่า control ทำงานจริง และอาจมีความเสี่ยงที่ไม่ได้รับการจัดการ": "Lacking evidence prevents verification that this control is operating effectively, potentially leaving unmanaged risk.",
    "และ": "and", "เวลา": "Time", "ระยะเวลา": "Duration", "วินาที": "seconds", "สถานะ": "Status",
    "ระดับข้อกำหนด": "Requirement level", "หลักฐาน": "Evidence",
    "เหตุผลและความเสี่ยง": "Rationale and risk", "แนวทางแก้ไข": "Remediation",
    "เอกสาร": "Document", "ข้อควรระวัง": "Caution", "ขอบเขต": "Scope",
    "อ้างผ่าน": "Referenced via", "แหล่งทางการ DGA": "Official DGA source",
    "ข้อความอ้างอิงทั้งข้อ": "Full requirement text", "เปิด PDF ที่หน้าข้อกำหนด": "Open PDF at requirement page",
    "ต้นฉบับจาก DGA": "Official DGA source", "คัดลอกไม่สำเร็จ": "Copy failed",
    "ถอดข้อความและจัดวรรคใหม่เพื่อให้อ่านง่าย โปรดใช้ PDF ต้นฉบับเป็นเอกสารอ้างอิงหลัก · ข้อของ DGA แสดงซ้อนอยู่ในข้อ WSS ที่อ้างถึง": "Transcribed and reformatted for readability; use the official PDF as the primary reference. DGA clauses are shown nested under referenced WSS clauses.",
    "NCSA Website Security Standard (WSS) พ.ศ. 2568": "NCSA Website Security Standard (WSS) B.E. 2568",
    "NCSA Website Security Standard (WSS) พ.ศ. 2568 — ภาคผนวก ข": "NCSA Website Security Standard (WSS) B.E. 2568 — Appendix B",
    "ตรวจขอบเขตขั้นต่ำตามระดับผลกระทบของเว็บไซต์": "Minimum scope assessed according to website impact level",
    "เว็บไซต์หน่วยงานภาครัฐ ตาม WSS ข้อ 5.6.4": "Government agency websites, pursuant to WSS clause 5.6.4",
    "คำแนะนำประกอบจากภาคผนวก ข ไม่เพิ่มข้อบังคับหรือเปลี่ยนระดับข้อกำหนดหลัก": "Guidance from Appendix B; does not add mandatory requirements or change core requirement levels",
    "รายงานนี้เป็นการสังเกตจากภายนอกแบบ low-impact ครอบคลุม DNS, TLS, HTTP headers, redirect และ HTML ที่ดาวน์โหลดได้ ไม่ใช่ VA/PT และไม่ยืนยัน Compliance ทั้งมาตรฐาน หัวข้อด้านนโยบาย กระบวนการ และ configuration ภายในต้องตรวจหลักฐานเพิ่มเติม": "This report is an external low-impact assessment covering DNS, TLS, HTTP headers, redirects, and downloadable HTML. It is not a VA/PT and does not certify full standard compliance; internal policy, process, and configuration items require additional evidence review.",
    "ยืนยันลบงาน Recon ของ ": "Confirm deleting Recon job for ",
    "มี asset ของ domain นี้ใน Recon service อยู่แล้ว กรุณาติดต่อผู้ดูแล": "This domain already exists in the Discovery service. Would you like to Rescan now or Import previous scan results?",
    "ตั้งค่า API Key สำหรับ Recon Service (Heyhack)": "Configure API Key for Recon Service (Heyhack)",
    "เปลี่ยน API Key": "Change API Key",
    "ระบบกำหนดให้ตั้งค่า API Key ของคุณเอง (Bring Your Own Key) และจะต้องเปลี่ยนใหม่ทุกๆ 30 วันเพื่อความปลอดภัย": "You are required to Bring Your Own Key (BYOK). For security, keys must be rotated every 30 days.",
    "ทดสอบ Key": "Test Key",
    "บันทึก API Key": "Save API Key",
    "กรุณากรอก API Key ก่อนทดสอบ": "Please enter an API Key before testing",
    "กำลังทดสอบ...": "Testing...",
    "เกิดข้อผิดพลาด": "An error occurred",
    "ทดสอบสำเร็จ! สามารถเชื่อมต่อ Heyhack ได้": "Test successful! Connected to Heyhack",
    "กำลังบันทึก...": "Saving...",
    "บันทึกสำเร็จ!": "Saved successfully!",
    "th-TH": "en-US",
    "ระดับความเร่งด่วนตาม สกมช.": "NCSA Urgency",
    "การแลกเปลี่ยนกุญแจ (Key Exchange)": "Key Exchange",
    "สูงสุด (Critical)": "Critical",
    "เสี่ยงต่อ HNDL ตั้งแต่วันนี้": "At risk of HNDL today",
    "ปานกลาง (Medium)": "Medium",
    "เพิ่มความยาวกุญแจเป็น 2 เท่า": "Double the key length",
    "(x + y) - z > 0 &rArr; ข้อมูลตกอยู่ในความเสี่ยง!": "(x + y) - z > 0 &rArr; Data is at risk!",
    "(ปี)": "(Years)",
    "ยังไม่มีข้อมูลผลการตรวจประเมินของเว็บไซต์เป้าหมาย": "No target website assessment data available",
    "กรุณากรอก HTTPS URI ในหน้าหลักแล้วเริ่มการประเมิน หรือเปิดรายงานจากประวัติ Assessment เพื่อดูรายงานความพร้อม PQC ของเว็บไซต์เป้าหมาย": "Please enter an HTTPS URI on the main page and start the assessment, or open a report from the Assessment History to view the target website's PQC readiness report.",
    "ไปที่หน้าเริ่ม Assessment": "Go to Start Assessment",
    "&larr; กลับไปผล Assessment หลัก": "&larr; Back to Main Report",
    "รองรับ PQC แล้ว": "PQC Ready",
    "กลุ่มกุญแจ PQC": "PQC Group",
    "โหมด Handshake": "Handshake Mode",
    "ยังยืนยันการรองรับ PQC ไม่ได้": "PQC Support Unconfirmed",
    "ยังไม่รองรับ PQC": "PQC Not Supported",
    "เพราะการตรวจ TLS handshake ไม่ได้รับข้อมูลกลุ่มแลกเปลี่ยนกุญแจที่เพียงพอ จึงยังยืนยันไม่ได้ว่า Server รองรับ PQC หรือไม่": "The TLS handshake probe did not receive sufficient key exchange information. Therefore, it is inconclusive whether the server supports PQC.",
    "ผลการตรวจ Key Exchange": "Key Exchange Result",
    "หมายเหตุ: Cipher Suite เพียงอย่างเดียวไม่สามารถยืนยัน PQC ได้ ต้องดูกลุ่ม Key Exchange ที่ Server เลือก": "Note: Cipher Suite alone cannot confirm PQC support. The selected Key Exchange group must be verified.",
    "ส่วนที่ ๑": "Section 1",
    "สรุปสถานะ SSL / TLS ปัจจุบัน (Current Cryptographic Profile)": "Current Cryptographic Profile",
    "ไม่พบ": "None",
    "อายุใบรับรองคงเหลือ": "Certificate Validity",
    " วัน": " days",
    "ตรวจ Cipher Suites และความเสี่ยงเพิ่มเติม": "Deep Cipher Suites & Risks Analysis",
    "ทดสอบ TLS handshake เพื่อดู cipher suites ที่ server ยอมรับ แล้วเทียบกับคำแนะนำ IETF BCP 195 โดยไม่ส่ง HTTP request หรือทดสอบ exploit": "Simulate TLS handshake to determine accepted cipher suites and check against IETF BCP 195 recommendations, without sending HTTP requests or executing exploits.",
    "วิเคราะห์ช่องโหว่ SSL/TLS เพิ่มเติม": "Analyze SSL/TLS Vulnerabilities",
    "ประเภทระบบรหัสลับ (Crypto Protocol)": "Crypto Protocol",
    "กรณีการใช้งาน (Use Case)": "Use Case",
    "ผลกระทบจากควอนตัม (Quantum Impact)": "Quantum Impact",
    "สถานะของเป้าหมายนี้": "Target Status",
    "ระบบรหัสลับแบบกุญแจอสมมาตร": "Asymmetric Cryptography",
    "มีความเสี่ยงและผลกระทบสูงสุดจากการโจมตีด้วย <em>Shor's Algorithm</em> (Exponential Speed-up) ถอดรหัสได้ในเวลาอันสั้น": "Highest risk and impact from <em>Shor's Algorithm</em> (Exponential Speed-up), can be decrypted in a short time.",
    "<span style=\"color: var(--green); font-weight: 700;\">🛡️ ปลอดภัย (รองรับ PQC Hybrid)</span>": "<span style=\"color: var(--green); font-weight: 700;\">🛡️ Safe (PQC Hybrid Supported)</span>",
    "<span style=\"color: var(--amber); font-weight: 700;\">⚠️ เสี่ยงต่อ HNDL (ใช้ Classical ECDH)</span>": "<span style=\"color: var(--amber); font-weight: 700;\">⚠️ HNDL Risk (Classical ECDH Used)</span>",
    "(RSA, ECDSA ในใบรับรอง TLS)": "(RSA, ECDSA in TLS Certificate)",
    "การลงลายมือชื่อและยืนยันตัวตน (Digital Signatures & Auth)": "Digital Signatures & Authentication",
    "เสี่ยงต่อการถูกปลอมแปลงลายมือชื่อและสร้างใบรับรองปลอมด้วย <em>Shor's Algorithm</em> เมื่อควอนตัมขนาดใหญ่เกิดขึ้น": "Risk of signature forgery and fake certificates via <em>Shor's Algorithm</em> once large-scale quantum computers are built.",
    "สูง (High)": "High",
    "เสี่ยงเมื่อเครื่องควอนตัมเกิดขึ้น": "Risk upon CRQC arrival",
    "⏳ ใบรับรองดั้งเดิม (รอการเปลี่ยนผ่านสู่ FIPS 204/205)": "⏳ Classical Certificate (Pending FIPS 204/205 transition)",
    "ระบบรหัสลับแบบกุญแจสมมาตร": "Symmetric Cryptography",
    "การเข้ารหัสลับข้อมูลการสื่อสาร (Bulk Encryption)": "Bulk Encryption",
    "ปลอดภัยน้อยลงจากการโจมตีด้วย <em>Grover's Algorithm</em> (Quadratic Speed-up) เทียบเท่าลดความยาวคีย์ลงครึ่งหนึ่ง": "Reduced security from <em>Grover's Algorithm</em> (Quadratic Speed-up), equivalent to halving the key length.",
    "✅ ปลอดภัย (แนะนำ AES-256)": "✅ Safe (AES-256 Recommended)",
    "ส่วนที่ ๒": "Section 2",
    "การประเมินความเสี่ยง Harvest Now, Decrypt Later (HNDL)": "Harvest Now, Decrypt Later (HNDL) Risk Assessment",
    "🔍 ภัยคุกคามแบบ \"ดักเก็บวันนี้ ถอดรหัสในอนาคต\" (Harvest Now, Decrypt Later)": "🔍 Harvest Now, Decrypt Later Threat",
    "ผู้ไม่ประสงค์ดี อาชญากร หรือหน่วยข่าวกรองต่างชาติ อาจกำลังดำเนินการ<strong>ดักฟังและบันทึกข้อมูลการสื่อสารที่ถูกเข้ารหัสลับเอาไว้ตั้งแต่วันนี้</strong> แม้ปัจจุบันคอมพิวเตอร์ทั่วไปจะไม่สามารถถอดรหัสได้ แต่ข้อมูลเหล่านั้นจะถูกเก็บไว้เพื่อรอวันที่คอมพิวเตอร์ควอนตัมขนาดใหญ่ (Cryptographically Relevant Quantum Computer - CRQC) ได้รับการพัฒนาจนสามารถคำนวณถอดรหัสลับในอนาคต": "Malicious actors, criminals, or foreign intelligence agencies may be <strong>intercepting and storing encrypted communications today</strong>. Although current computers cannot decrypt them, this data is kept until a Cryptographically Relevant Quantum Computer (CRQC) is developed to decrypt it in the future.",
    "<strong>บทเรียนจริงในประวัติศาสตร์:</strong> กรณีนี้เทียบเคียงได้กับ <em>โครงการเวโนนา (Venona Project)</em> ในช่วงสงครามเย็น (พ.ศ. ๒๔๘๖ – ๒๕๒๓) ที่หน่วยงานความมั่นคงของสหรัฐฯ ทำการดักเก็บข้อมูลโทรเลขของสหภาพโซเวียตที่เข้ารหัสไว้ และสามารถถอดรหัสลับเพื่อเปิดเผยสายลับจารกรรมได้สำเร็จในเวลาต่อมาหลายสิบปี": "<strong>Historical Lesson:</strong> This is comparable to the <em>Venona Project</em> during the Cold War, where US intelligence intercepted encrypted Soviet telegrams and successfully decrypted them decades later to uncover espionage networks.",
    "<strong>ข้อมูลที่ตกอยู่ในความเสี่ยงสูงสุด:</strong> ข้อมูลความลับที่มีความจำเป็นต้องจัดเก็บรักษาไว้นานกว่า ๑๐ ปี เช่น <em>ข้อมูลความลับระดับชาติ, การทหาร, ข้อมูลธุรกรรมการเงินและการธนาคาร, ข้อมูลด้านสุขภาพและการแพทย์, และข้อมูลส่วนบุคคล (PDPA)</em>": "<strong>Data at Highest Risk:</strong> Confidential data requiring retention for over 10 years, such as <em>national secrets, military data, financial transactions, healthcare records, and personal data (PII).</em>",
    "แบบจำลองการประเมินความเสี่ยงเชิงเวลา: โมเดล Mosca (Mosca Model)": "Time-based Risk Assessment: Mosca Model",
    "โมเดล Mosca พัฒนาโดย ศาสตราจารย์ Michele Mosca ผู้เชี่ยวชาญด้านรหัสลับควอนตัม (University of Waterloo) เพื่อประเมินกรอบเวลาความเสี่ยงขององค์กร โดยประกอบด้วย ๓ ตัวแปรสำคัญ:": "The Mosca Model, developed by Dr. Michele Mosca (University of Waterloo), evaluates the risk timeframe for organizations based on 3 key variables:",
    "ระยะเวลาที่องค์กรต้องใช้ในการเปลี่ยนแปลงและย้ายระบบให้รองรับ PQC ทั้งหมด ผู้เชี่ยวชาญประเมินว่าองค์กรหนึ่ง ๆ อาจต้องใช้เวลา <strong>๕ ถึง ๒๐ ปี</strong> (เช่นเดียวกับในอดีตที่องค์กรใช้เวลากว่า ๒๐ ปีในการเปลี่ยนผ่านจาก DES สู่ AES)": "The time required for an organization to migrate to a quantum-safe infrastructure. Experts estimate this takes <strong>5 to 20 years</strong> (similar to the historic DES to AES transition).",
    "ระยะเวลาที่ข้อมูลสำคัญขององค์กรต้องถูกรักษาความลับไว้ตามกฎหมายหรือนโยบาย เช่น ข้อมูลส่วนบุคคล (PDPA), ความลับทางการแพทย์, ข้อมูลสถาบันการเงิน มักมีอายุ <strong>๑๐ ปีขึ้นไป</strong>": "The required lifespan for data confidentiality based on regulations or policies. Personal data (PII), medical records, and financial data often require <strong>10+ years</strong> of protection.",
    "ระยะเวลาก่อนที่คอมพิวเตอร์ควอนตัมขนาดใหญ่จะเกิดขึ้นจริง สำนักงานความมั่นคงสารสนเทศเยอรมนี (BSI) และผู้เชี่ยวชาญสากลคาดการณ์ไว้ที่ประมาณ <strong>พ.ศ. ๒๕๗๘ (อีกประมาณ ๑๐ ปี)</strong>": "The time until large-scale quantum computers become a reality. The German BSI and global experts estimate this around <strong>2035 (approx. 10 years away)</strong>.",
    "🛡️ ผลการประเมินสำหรับเว็บไซต์นี้: มีเกราะป้องกันความเสี่ยง PQC เรียบร้อยแล้ว": "🛡️ Assessment Result: PQC Protected",
    "⚠️ ผลการประเมินสำหรับเว็บไซต์นี้: ตกอยู่ในโซนความเสี่ยง (At Risk Zone)!": "⚠️ Assessment Result: At Risk Zone!",
    "ส่วนที่ ๓": "Section 3",
    "คำแนะนำตามแนวทางปฏิบัติของ สกมช. (NCSA Guidelines)": "NCSA Guidelines & Recommendations",
    "๑. มาตรการเชิงเทคนิคสำหรับระบบเว็บไซต์ (Technical Remediation)": "1. Technical Remediation for Websites",
    "สกมช. แนะนำแนวทางการปรับปรุงระบบรหัสลับเพื่อรองรับยุคควอนตัมดังนี้:": "NCSA recommends the following approaches to upgrade cryptographic systems for the quantum era:",
    "<strong>ปรับใช้ระบบแบบผสม (Hybrid Solutions):</strong> ผสมผสานระบบรหัสลับดั้งเดิมและ PQC เข้าด้วยกัน (เช่น <code>X25519MLKEM768</code> ตามมาตรฐาน NIST FIPS 203) ตามคำแนะนำของ ANSSI, BSI และ IETF (RFC 9370) เพื่อให้ระบบยังคงความมั่นคงปลอดภัยแบบสองชั้น และไม่ส่งผลกระทบต่ออุปกรณ์รุ่นเก่าที่ไม่รองรับ": "<strong>Adopt Hybrid Solutions:</strong> Combine classical cryptography with PQC (e.g., <code>X25519MLKEM768</code> per NIST FIPS 203) as recommended by ANSSI, BSI, and IETF (RFC 9370) to maintain dual-layer security without breaking compatibility with older devices.",
    "<strong>การปรับแต่ง Web Server / Reverse Proxy:</strong> อัปเกรด OpenSSL (3.2+) และ Web Server เช่น NGINX หรือ Envoy ให้เปิดใช้งานกลุ่มกุญแจ Post-Quantum": "<strong>Web Server / Reverse Proxy Configuration:</strong> Upgrade OpenSSL (3.2+) and web servers like NGINX or Envoy to enable Post-Quantum key groups.",
    "ตัวอย่างการตั้งค่า NGINX (ssl_ecdh_curve) สำหรับรองรับ PQC Hybrid:": "NGINX configuration example (ssl_ecdh_curve) for PQC Hybrid:",
    "<strong>เปิดใช้ฟังก์ชัน PQC บน Edge / CDN / WAF:</strong> สำหรับผู้ให้บริการคลาวด์และ CDN ชั้นนำ (เช่น Cloudflare, F5 Distributed Cloud, AWS) สามารถเปิดใช้งาน Post-Quantum Hybrid ในระดับ Ingress ได้ทันที": "<strong>Enable PQC on Edge / CDN / WAF:</strong> Leading cloud and CDN providers (e.g., Cloudflare, F5 Distributed Cloud, AWS) support enabling Post-Quantum Hybrid at the Ingress level immediately.",
    "<strong>ยึดหลักความคล่องตัวของระบบรหัสลับ (Crypto Agility):</strong> ออกแบบระบบให้สามารถสับเปลี่ยนอัลกอริทึมได้อย่างยืดหยุ่นและรวดเร็ว เนื่องจากอัลกอริทึม PQC อาจมีการค้นพบจุดอ่อนใหม่ในอนาคต (เช่นกรณีศึกษาอัลกอริทึม SIKE ที่ถูกค้นพบช่องโหว่ในภายหลัง)": "<strong>Adopt Crypto Agility:</strong> Design systems to switch algorithms flexibly and quickly, as new vulnerabilities in PQC algorithms may be discovered in the future (e.g., the SIKE algorithm case).",
    "๒. ขั้นตอนการเตรียมความพร้อม ๗ ขั้นตอนขององค์กร (NCSA 7-Step Roadmap)": "2. NCSA 7-Step Roadmap for Organizations",
    "แนวทางปฏิบัติการเตรียมความพร้อมที่ สกมช. ร่วมกับ ควอนตัม เทคโนโลยี ฟาวเดชั่น กำหนดขึ้นสำหรับหน่วยงานภาครัฐและโครงสร้างพื้นฐานสำคัญ (CII):": "Preparation guidelines established by NCSA in collaboration with Quantum Technology Foundation for government agencies and Critical Information Infrastructure (CII):",
    "๑": "1",
    "จัดทำแผนงาน (Roadmap)": "Roadmap Creation",
    "กำหนดบุคลากรเพื่อจัดทำแผนการเตรียมความพร้อมต่อภัยควอนตัมแต่เนิ่นๆ ช่วยให้การเปลี่ยนผ่านราบรื่นและสามารถประเมินงบประมาณการลงทุนได้ล่วงหน้า": "Assign personnel to create an early quantum-threat readiness plan, facilitating smooth transition and upfront budget estimation.",
    "๒": "2",
    "เสริมสร้างความตระหนักรู้ (Awareness)": "Awareness Building",
    "ให้ความรู้แก่บุคลากรทุกแผนก รวมถึงฝ่ายจัดซื้อจัดจ้าง เพื่อให้เลือกจัดซื้อซอฟต์แวร์หรือฮาร์ดแวร์ที่มีข้อกำหนดรองรับการรักษาความปลอดภัยยุคควอนตัม": "Educate personnel across all departments, including procurement, to ensure new software/hardware purchases include quantum-safe requirements.",
    "๓": "3",
    "กำหนดหน้าที่ความรับผิดชอบ": "Assign Responsibilities",
    "มอบหมายความรับผิดชอบให้ชัดเจนในแต่ละส่วนงาน บุคลากรต้องมีความเข้าใจเกี่ยวกับเทคโนโลยีระบบรหัสลับที่องค์กรตนเองเลือกใช้": "Clearly assign responsibilities across departments. Personnel must understand the cryptographic technologies used by their organization.",
    "๔": "4",
    "จัดทำรายการสินทรัพย์ทางสารสนเทศ": "Information Assets Inventory",
    "<strong>(ขั้นตอนสำคัญที่สุด)</strong> สำรวจ Data Inventory (ข้อมูลที่ต้องเก็บ > 10 ปี) และ Crypto Assets Inventory (รายการอัลกอริทึม, โพรโทคอล, ใบรับรอง CA) อาจใช้เครื่องมือ Crypto Healthcheck ช่วยสแกน": "<strong>(Most Critical Step)</strong> Survey Data Inventory (data stored >10 years) and Crypto Assets Inventory (algorithms, protocols, CAs). Crypto Healthcheck tools can assist.",
    "๕": "5",
    "ประเมินความเหมาะสมของเทคโนโลยี": "Technology Assessment",
    "ประเมินประสิทธิภาพ ข้อดีข้อเสีย และผลกระทบต่อเครือข่าย โดยพิจารณาใช้เทคโนโลยี PQC Hybrid Solution ตามมาตรฐานสากล": "Evaluate performance, pros/cons, and network impact, considering PQC Hybrid Solutions based on international standards.",
    "๖": "6",
    "ทำการทดลองและทดสอบ (Testing)": "Testing",
    "เริ่มต้นทดสอบระบบในสภาพแวดล้อมจำลองล่วงหน้า เพื่อสร้างความเข้าใจและตรวจหาปัญหาที่อาจเกิดกับอุปกรณ์ขนาดเล็ก (เช่น IoTs)": "Start testing in simulated environments early to build understanding and detect potential issues with small devices (e.g., IoTs).",
    "๗": "7",
    "ติดตามความก้าวหน้าอย่างต่อเนื่อง": "Continuous Monitoring",
    "ติดตามความก้าวหน้าของการพัฒนาคอมพิวเตอร์ควอนตัมอย่างต่อเนื่อง โดยเฉพาะตัวชี้วัด \"Logical Qubits\" และประเมินความเสี่ยงซ้ำเป็นระยะ": "Continuously monitor quantum computing advancements, especially \"Logical Qubits\" metrics, and periodically reassess risks.",
    "๓. แนวทางการสื่อสารเพื่อสร้างความตระหนักรู้ ๓ ระดับภายในองค์กร": "3. 3-Level Awareness Communication Guidelines",
    "ผู้บริหารระดับสูง (Executive)": "Executives",
    "จัดเตรียมข้อมูลด้านผลกระทบต่อยุทธศาสตร์องค์กร": "Prepare data on strategic organizational impact",
    "สนับสนุนการตัดสินใจเชิงนโยบายและการลงทุน": "Support policy and investment decisions",
    "กำหนดนโยบายการจัดซื้อจัดจ้างที่คำนึงถึง PQC": "Establish PQC-aware procurement policies",
    "ระดับผู้จัดการ (Managerial)": "Managers",
    "จัดทำแผนงานเชิงกลยุทธ์และการจัดลำดับความสำคัญ": "Create strategic plans and prioritize initiatives",
    "บริหารจัดการทรัพยากรและโครงการเปลี่ยนผ่าน": "Manage resources and transition projects",
    "แปลงนโยบายของผู้บริหารสู่แผนงานเชิงปฏิบัติ": "Translate executive policies into operational plans",
    "ระดับปฏิบัติการ (Operational)": "Operators",
    "จัดเตรียมแนวปฏิบัติเชิงเทคนิคสำหรับระบบเครือข่าย/เว็บ": "Prepare technical guidelines for network/web systems",
    "ดำเนินการอัปเกรดซอฟต์แวร์ ฮาร์ดแวร์ และใบรับรอง": "Execute software, hardware, and certificate upgrades",
    "ทดสอบความเข้ากันได้และการทำงานร่วมกัน (Interoperability)": "Test compatibility and interoperability",
    "ข้อ": "Clause",
    "ยังไม่มีประวัติ เมื่อสแกนสำเร็จระบบจะบันทึกรายงานไว้ให้เรียกดูย้อนหลัง": "No history yet. Successful scans will be saved here.",
    "เลือกเพื่อเปรียบเทียบ": "Select to compare",
    "ไม่มีรายงานฉบับเต็ม": "No full report",
    "ดูรายงาน": "View Report",
    "ลบ": "Delete",
    "สแกนเมื่อ ": "Scanned ",
    "มาตรฐานการรักษาความมั่นคงปลอดภัยสำหรับเว็บไซต์ (WSS) พ.ศ. 2568": "NCSA Website Security Standard (WSS) B.E. 2568",
    "หน้า": "page",
    "วิกฤต": "Critical",
    "เหมาะสม": "Good",
    "ไม่พบข้อสังเกตจากเกณฑ์ที่ตรวจ": "No issues found based on criteria",
    "แนะนำ:": "Recommend:",
    "พบทั้งหมด": "Total Found",
    "Protocols ที่รองรับ:": "Supported Protocols:",
    " · ผลถูกจำกัดด้วยเวลา/จำนวน handshake": " · Results limited by time/handshakes",
    "สถานะ": "Status",
    "ข้อสังเกต": "Remarks",
    "ไม่พบ cipher suite ที่ TLS engine ของระบบสามารถเจรจาได้": "No cipher suites successfully negotiated by the system's TLS engine",
    "ขอบเขต:": "Scope:",
    "กำลังวิเคราะห์ Cipher Suites…": "Analyzing Cipher Suites…",
    "กำลังทำ TLS handshake แบบจำกัดผลกระทบ อาจใช้เวลาประมาณ 30 วินาที…": "Performing limited TLS handshakes. This may take up to 30 seconds…",
    "วิเคราะห์ TLS ไม่สำเร็จ": "Failed to analyze TLS",
  };

  Object.assign(EN, {
    "สำเร็จ": "Success",
    "ยังไม่มีงาน Recon": "No Recon jobs",
    "ไม่พบ Asset — สแกนใหม่เลย": "Asset not found — Rescan now",
    "ลบงาน Recon": "Delete Recon Job",
    "แสดง / ซ่อนผล · ": "Toggle results · ",
    "จำนวน hostname": "Hostnames count",
    "จำนวน services": "Services count",
    "ไม่พบ hostname/services ในขอบเขต domain นี้": "No hostnames/services found in this domain scope",
    "ทำ Assessment ต่อ": "Proceed to Assessment",
    "อายุใบรับรองคงเหลือ": "Certificate Validity",
    "ตรวจ Cipher Suites และความเสี่ยงเพิ่มเติม": "Deep Cipher Suites & Risks Analysis",
    "ประเภทระบบรหัสลับ (Crypto Protocol)": "Crypto Protocol",
    "ทดสอบ TLS handshake เพื่อดู cipher suites ที่ server ยอมรับ แล้วเทียบกับคำแนะนำ IETF BCP 195 โดยไม่ส่ง HTTP request หรือทดสอบ exploit": "Simulate TLS handshake to determine accepted cipher suites and check against IETF BCP 195 recommendations, without sending HTTP requests or executing exploits.",
    "RC4 มีจุดอ่อนทางการเข้ารหัสและห้ามใช้งานตาม RFC 7465": "RC4 has cryptographic weaknesses and is prohibited per RFC 7465",
    "ใช้อัลกอริทึม legacy ที่มีความแข็งแรงไม่เพียงพอ": "Uses legacy algorithms with insufficient strength",
    "ใช้ MD5 ซึ่งไม่เหมาะกับการรักษาความมั่นคงปลอดภัย": "Uses MD5, which is unsuitable for security",
    "ปิด cipher suite ที่ใช้ MD5": "Disable cipher suites that use MD5",
    "ใช้ CBC ซึ่งควรหลีกเลี่ยงหากยืนยัน encrypt-then-MAC ไม่ได้": "Uses CBC, which should be avoided if encrypt-then-MAC cannot be verified",
    "ใช้ RSA key transport จึงไม่มี forward secrecy": "Uses RSA key transport, lacking forward secrecy",
    "ใช้ ECDHE พร้อม AEAD": "Use ECDHE with AEAD",
    "ใช้ SHA-1 เป็น MAC": "Uses SHA-1 as MAC",
    "เลือก suite ที่ใช้ SHA-256/384 และ AEAD": "Select suites using SHA-256/384 and AEAD",
    "ปิด TLS 1.0/1.1 และกำหนดขั้นต่ำเป็น TLS 1.2": "Disable TLS 1.0/1.1 and set minimum to TLS 1.2",
    "ปิด cipher suite แบบ NULL/anonymous": "Disable NULL/anonymous cipher suites",
    "ปิด export/short-key cipher suites": "Disable export/short-key cipher suites",
    "ปิด RC4": "Disable RC4",
    "ปิด DES/3DES/IDEA": "Disable DES/3DES/IDEA",
    "เลือก AEAD เช่น AES-GCM หรือ ChaCha20-Poly1305": "Select AEAD such as AES-GCM or ChaCha20-Poly1305",
    "ไม่มีการเข้ารหัสหรือไม่มีการยืนยันตัวตน": "No encryption or no authentication",
    "ตั้งค่า API Key สำหรับ Recon Service (Heyhack)": "Configure API Key for Recon Service (Heyhack)",
    "เปลี่ยน API Key": "Change API Key",
    "ระบบกำหนดให้ตั้งค่า API Key ของคุณเอง (Bring Your Own Key) และจะต้องเปลี่ยนใหม่ทุกๆ 30 วันเพื่อความปลอดภัย": "The system requires you to bring your own API Key (BYOK), which must be rotated every 30 days for security.",
    "ความแข็งแรงของกุญแจต่ำกว่า 112 บิต": "Key strength is less than 112 bits",
    "ผลขึ้นกับ cipher suites ที่ TLS engine ของ WSS เสนอได้ และไม่ครอบคลุมทุกการทดสอบของ SSL Labs เช่น client simulation, certificate chain หลาย trust store, OCSP และ known implementation CVEs": "Results depend on cipher suites offered by the WSS TLS engine and do not cover all SSL Labs tests such as client simulation, multiple trust store certificate chains, OCSP, and known implementation CVEs.",
    "ใช้ TLS version ที่เหมาะสม": "Use appropriate TLS versions",
    "Certificate ถูกต้องและไม่ใกล้หมดอายุ": "Certificate is valid and not near expiry",
    "การเตรียมความพร้อมสำหรับการเข้ารหัสลับยุคหลังควอนตัม (Post-Quantum Cryptography - PQC)": "Post-Quantum Cryptography (PQC) Readiness",
    "HTTPS/TLS ใช้งานได้สำหรับ URI ที่ระบุ": "HTTPS/TLS is available for the specified URI",
    "HTTP Exposure Behavior ของ URI ที่ระบุ": "HTTP exposure behavior for the specified URI",
    "HSTS และ Browser Upgrade Protection": "HSTS and browser upgrade protection",
    "กำหนด Content-Security-Policy": "Configure Content-Security-Policy",
    "ป้องกัน MIME type sniffing": "Prevent MIME type sniffing",
    "กำหนด Referrer-Policy": "Configure Referrer-Policy",
    "จำกัด Browser capabilities ด้วย Permissions-Policy": "Restrict browser capabilities with Permissions-Policy",
    "กำหนด Security attributes ของ Cookie": "Configure cookie security attributes",
    "ไม่มี Mixed content ใน HTML หน้าแรก": "No mixed content in the initial HTML",
    "ลดการเปิดเผยข้อมูล Web server": "Reduce web server information disclosure",
    "PQC (ควอนตัม)": "PQC (Quantum)",
    "Post-Quantum (PQC)": "Post-Quantum (PQC)",
    "ความพร้อม PQC": "PQC readiness",
    "อัลกอริทึม": "Algorithm",
    "ความเสี่ยง SNDL": "SNDL risk",
    "ปลอดภัย": "Protected",
    "เสี่ยงถูกดักเก็บถอดรหัส": "Vulnerable to harvest attacks",
    "โหมด Handshake": "Handshake mode",
    "WSS ข้อ 6.2.7 & ภาคผนวก ข": "WSS clause 6.2.7 & Appendix B",

    "การปิด TLS 1.0/1.1 ลดความเสี่ยงจาก protocol และ cipher รุ่นเก่าที่ไม่ควรใช้แล้ว": "Disabling TLS 1.0/1.1 reduces exposure to obsolete protocols and cipher suites.",
    "การรองรับ TLS 1.0/1.1 เปิดโอกาสให้ client เจรจาใช้ protocol เก่า ซึ่งเพิ่มความเสี่ยงจากจุดอ่อนและ cipher ที่ล้าสมัย": "Supporting TLS 1.0/1.1 allows clients to negotiate obsolete protocols, increasing exposure to legacy protocol and cipher weaknesses.",
    "Certificate ที่ผ่านการตรวจสอบและมีอายุเพียงพอช่วยยืนยันตัวตนเว็บไซต์และลดโอกาสบริการหยุดจากใบรับรองหมดอายุ": "A validated certificate with sufficient remaining lifetime authenticates the website and reduces the risk of an outage caused by certificate expiry.",
    "Certificate ที่ไม่ถูกต้องหรือใกล้หมดอายุอาจทำให้ Browser เตือนหรือปฏิเสธการเชื่อมต่อ กระทบความน่าเชื่อถือและความต่อเนื่องของบริการ": "An invalid or near-expiry certificate may cause browsers to warn or reject connections, affecting trust and service continuity.",
    "การเปิดใช้ Post-Quantum Hybrid Key Exchange ช่วยปกป้องข้อมูลที่ถูกส่งผ่านช่องทางเข้ารหัสจากการดักเก็บเพื่อรอถอดรหัสในอนาคตเมื่อมีคอมพิวเตอร์ควอนตัม (Store Now, Decrypt Later)": "Enabling Post-Quantum Hybrid Key Exchange protects encrypted traffic against 'Store Now, Decrypt Later' quantum attacks.",
    "การใช้เฉพาะ Classical Cryptography (RSA/ECDH) มีความเสี่ยงต่อการถูกบันทึกข้อมูลการสื่อสารในปัจจุบันและนำไปถอดรหัสในอนาคต (Store Now, Decrypt Later) เมื่อคอมพิวเตอร์ควอนตัมมีขีดความสามารถเพียงพอ": "Relying solely on classical cryptography (RSA/ECDH) leaves encrypted communications vulnerable to being recorded today and decrypted later once cryptographically relevant quantum computers emerge.",
    "วางแผนอัปเกรด Web Server, Reverse Proxy หรือ CDN/WAF (เช่น NGINX, Cloudflare, F5 BIG-IP) ให้รองรับ Post-Quantum Hybrid Key Exchange (ตามมาตรฐาน NIST FIPS 203 ML-KEM) เพื่อเตรียมความพร้อมรับมือภัยคุกคามจากคอมพิวเตอร์ควอนตัม": "Plan to upgrade Web Server, Reverse Proxy, or CDN/WAF (e.g. NGINX, Cloudflare, F5 BIG-IP) to support Post-Quantum Hybrid Key Exchange (NIST FIPS 203 ML-KEM) in preparation for quantum threats.",
    "URI รับการเชื่อมต่อผ่าน TLS ได้ ข้อมูลระหว่างผู้ใช้กับเว็บไซต์จึงได้รับการเข้ารหัสและตรวจสอบความถูกต้องระหว่างทาง": "The URI accepts TLS connections, providing encryption and integrity protection between users and the website.",
    "หาก HTTPS ใช้งานไม่ได้ ผู้ใช้อาจไม่สามารถสร้างช่องทางที่เข้ารหัสและยืนยันตัวตนของเว็บไซต์ได้": "If HTTPS is unavailable, users cannot establish an encrypted channel or reliably authenticate the website.",
    "URI ไม่ส่งเนื้อหาผ่าน HTTP หรือบังคับไป HTTPS โดยตรง จึงลดโอกาสที่ข้อมูลจะถูกอ่านหรือแก้ไขระหว่างทาง": "The URI does not serve content over HTTP or redirects directly to HTTPS, reducing opportunities for interception or modification in transit.",
    "การส่งเนื้อหาหรือ redirect ต่อไปยัง HTTP ทำให้เกิด plaintext request เพิ่ม ซึ่งผู้โจมตีระหว่างทางอาจดักอ่านหรือแก้ไขก่อนถึง HTTPS ได้": "Serving content or redirecting to another HTTP URL creates an additional plaintext request that an on-path attacker could intercept or modify before HTTPS is reached.",
    "HSTS หรือ preload ช่วยให้ Browser บังคับใช้ HTTPS และลดความเสี่ยง SSL stripping สำหรับผู้ใช้ที่ได้รับ policy แล้ว": "HSTS or preload makes browsers enforce HTTPS and reduces SSL-stripping risk for users who have received the policy.",
    "เมื่อไม่มี HSTS/preload การเข้าครั้งแรกหรือ URL แบบ HTTP ยังพึ่งพา redirect และอาจถูกผู้โจมตีระหว่างทางแทรกแซงได้": "Without HSTS or preload, first visits and HTTP URLs still depend on redirects and may be intercepted by an on-path attacker.",
    "CSP จำกัดแหล่งที่ Browser อนุญาตให้โหลดหรือรันเนื้อหา ช่วยลดผลกระทบของ XSS และ content injection": "CSP restricts the sources from which browsers may load or execute content, reducing the impact of XSS and content injection.",
    "เมื่อไม่มี CSP โค้ดที่ถูก inject มีข้อจำกัดน้อยลงในการโหลด script หรือส่งข้อมูลออกไปยังปลายทางภายนอก": "Without CSP, injected code has fewer restrictions on loading scripts or exfiltrating data to external destinations.",
    "ค่า nosniff ป้องกัน Browser คาดเดาชนิดไฟล์ต่างจาก Content-Type และลดโอกาสประมวลผลเนื้อหาในรูปแบบที่ไม่ตั้งใจ": "The nosniff value prevents browsers from guessing a type different from Content-Type and reduces unintended content execution.",
    "หากไม่มี nosniff Browser บางกรณีอาจตีความชนิดไฟล์เอง ทำให้ไฟล์หรือ response ที่กำหนดชนิดผิดถูกประมวลผลอย่างไม่ปลอดภัย": "Without nosniff, browsers may infer a file type and process incorrectly labelled files or responses unsafely.",
    "Referrer-Policy จำกัดข้อมูล URL ที่ส่งไปกับ request ภายนอก ช่วยลดการรั่วไหลของ path, query และบริบทการใช้งาน": "Referrer-Policy limits URL information sent with external requests, reducing leakage of paths, queries, and browsing context.",
    "เมื่อไม่มี policy Browser อาจส่ง URL ต้นทางมากเกินจำเป็นไปยังระบบภายนอก ซึ่งอาจเปิดเผย path หรือข้อมูลใน query string": "Without a policy, browsers may send excessive source URL details to external systems, exposing paths or query-string data.",
    "Permissions-Policy จำกัดความสามารถของหน้าและ iframe เช่น กล้อง ไมโครโฟน และตำแหน่ง ให้เหลือเฉพาะที่จำเป็น": "Permissions-Policy restricts page and iframe capabilities such as camera, microphone, and location to those that are necessary.",
    "เมื่อไม่มี policy เนื้อหาหรือ iframe อาจร้องขอ Browser capability ได้กว้างเกินจำเป็น เพิ่มผลกระทบหาก third-party content ถูกบุกรุก": "Without a policy, content or iframes may request broader browser capabilities than necessary, increasing the impact of compromised third-party content.",
    "Cookie มี attributes หลักครบ ช่วยลดการส่งผ่านช่องทางไม่เข้ารหัส การเข้าถึงจาก JavaScript และ cross-site request บางรูปแบบ": "The cookie has the key security attributes, reducing unencrypted transmission, JavaScript access, and certain cross-site request risks.",
    "Cookie ที่ขาด Secure, HttpOnly หรือ SameSite เสี่ยงถูกส่งผ่านช่องทางไม่เข้ารหัส ถูกอ่านจาก script หรือถูกใช้ใน cross-site request ตาม attribute ที่ขาด": "A cookie missing Secure, HttpOnly, or SameSite may be sent without encryption, read by scripts, or included in cross-site requests, depending on the missing attribute.",
    "ไม่พบ resource HTTP ใน HTML ที่ตรวจ ช่วยให้เนื้อหาหน้าเว็บไม่ลดระดับออกจากช่องทาง HTTPS": "No HTTP resources were found in the inspected HTML, helping the page remain within the HTTPS security boundary.",
    "Mixed content อาจถูกดักอ่านหรือแก้ไขระหว่างทาง และ Browser อาจบล็อก resource จนหน้าเว็บทำงานผิดปกติ": "Mixed content may be intercepted or modified in transit, and browsers may block it and break page functionality.",
    "Server header เปิดเผยข้อมูลเทคโนโลยี ช่วยให้ผู้โจมตีสำรวจและเลือกเทคนิคได้ง่ายขึ้น แม้ยังไม่ใช่ช่องโหว่โดยตัวมันเอง": "The Server header discloses technology information that may help attackers with reconnaissance, although it is not a vulnerability by itself.",

    "ไม่พบ TLS 1.0/1.1; ตรวจ TLS 1.2/1.3 แล้ว": "TLS 1.0/1.1 not detected; TLS 1.2/1.3 were tested.",
    "อ่านวันหมดอายุไม่ได้": "Could not read the certificate expiry date.",
    "Port 80 ปฏิเสธการเชื่อมต่อ และ HTTPS ใช้งานได้": "Port 80 refused the connection and HTTPS is available.",
    "ไม่พบ server-side redirect": "No server-side redirect was found.",
    "การตรวจเว็บไซต์จากภายนอกไม่สามารถพิสูจน์ข้อนี้ได้": "An external website assessment cannot verify this requirement.",
    "Cookie มี Secure, HttpOnly และ SameSite": "The cookie has Secure, HttpOnly, and SameSite.",
    "ไม่พบ http:// resource ใน HTML ที่ดาวน์โหลด": "No http:// resources were found in the downloaded HTML.",
    "แก้ redirect destination ให้ใช้ HTTPS": "Change the redirect destination to HTTPS.",
    "ปิด TLS 1.0 และ TLS 1.1": "Disable TLS 1.0 and TLS 1.1.",
    "ต่ออายุ certificate และตรวจสอบ certificate lifecycle": "Renew the certificate and review its lifecycle management.",
    "กำหนด X-Content-Type-Options: nosniff": "Set X-Content-Type-Options: nosniff.",
    "เปลี่ยน resource URL เป็น HTTPS": "Change resource URLs to HTTPS."
  });

  Object.assign(EN, {
    "ภาคผนวก ข ระบุเป็นข้อมูลเพิ่มเติมว่าหน่วยงานอาจพิจารณากำหนด HTTP response headers ที่เหมาะสม เพื่อเพิ่มความมั่นคงปลอดภัยต่อการโจมตีเว็บที่พบบ่อย เช่น XSS, CSRF และ clickjacking โดยให้เลือกตามบริบทและความเสี่ยงของแอปพลิเคชัน": "Appendix B provides informative guidance that organizations may consider appropriate HTTP response headers to reduce common web risks such as XSS, CSRF, and clickjacking, selected according to the application's context and risks.",
    "ข้อเสนอแนะและคำอธิบายเพิ่มเติมสำหรับการพัฒนาเว็บอย่างมั่นคงปลอดภัย ไม่ได้กำหนดให้ต้องมี HTTP header ทุกชื่อหรือเปลี่ยนระดับข้อกำหนดหลัก": "Informative secure web development guidance; it does not mandate every named HTTP header or change the level of the main requirement.",
    "6.2.1 — การพัฒนาโปรแกรมประยุกต์บนเว็บอย่างมั่นคงปลอดภัย": "6.2.1 — Secure web application development"
  });

  Object.assign(EN, {
    "การตั้งค่าโปรแกรมสำหรับให้บริการเว็บ — การปกปิดข้อมูล": "Web server software configuration — information disclosure",
    "ภาคผนวก ข แนะนำให้ลดการเปิดเผยข้อมูลจากการเชื่อมต่อ เช่น ชื่อโปรแกรมสำหรับให้บริการเว็บและระบบปฏิบัติการ รวมถึงปิดการแสดงรายละเอียดของระบบในกรณีที่ให้บริการผิดพลาด": "Appendix B recommends reducing information exposed through connections, such as web server software and operating system details, and suppressing detailed system information in error responses.",
    "คำแนะนำประกอบการตั้งค่า Web Server ไม่ใช่หลักฐานยืนยันว่า server ได้รับการ patch หรือเป็นข้อบังคับให้ซ่อน Server header ทั้งหมด": "Supplementary web server configuration guidance; hiding details does not prove patch status and does not mandate removing the entire Server header."
  });

  Object.assign(EN, {
    "คำแนะนำประกอบจากภาคผนวก ข ไม่เพิ่มข้อบังคับหรือเปลี่ยนระดับข้อกำหนดหลัก": "Supplementary Appendix B guidance; it adds no new obligation or change to the main requirement level.",
    "การพัฒนาโปรแกรมประยุกต์บนเว็บอย่างมั่นคงปลอดภัย": "Secure web application development",
    "ภาคผนวก ข เสนอให้พิจารณา threat modeling, secure coding, การตรวจสอบข้อมูลนำเข้า, การจัดการเซสชัน, การเข้ารหัส และการทดสอบความมั่นคงปลอดภัยอย่างเป็นระบบ": "Appendix B suggests considering threat modeling, secure coding, input validation, session management, encryption, and systematic security testing.",
    "การพัฒนาโปรแกรมประยุกต์บนเว็บ — การเข้ารหัสข้อมูล": "Web application development — data encryption",
    "ภาคผนวก ข แนะนำให้ใช้ขั้นตอนวิธีเข้ารหัสและโพรโทคอลการสื่อสารที่เป็นมาตรฐาน เพื่อป้องกันข้อมูลระหว่างส่งผ่าน": "Appendix B recommends standard encryption algorithms and communication protocols to protect data in transit.",
    "การพัฒนาโปรแกรมประยุกต์บนเว็บ — การบริหารจัดการเซสชัน": "Web application development — session management",
    "ภาคผนวก ข แนะนำการจัดการเซสชันอย่างปลอดภัยเพื่อปกป้องรหัสเซสชันและรักษาความลับกับความสมบูรณ์ของข้อมูลเซสชัน": "Appendix B recommends secure session management to protect session identifiers and preserve the confidentiality and integrity of session data.",
    "เป็นหลักการทั่วไป ไม่ได้ระบุชื่อ Cookie attributes ทุกตัวในผลตรวจ": "General guidance; it does not name every cookie attribute checked by the scanner.",
    "การเลือกประเภท TLS Certificate — Cipher Suite": "TLS certificate selection — cipher suites",
    "ภาคผนวก ข แนะนำให้เลือกชุดรหัสที่รองรับ TLS 1.3 และหลีกเลี่ยงโปรโตคอลที่เลิกใช้แล้ว เช่น SSL 2.0 และ SSL 3.0": "Appendix B recommends cipher suites compatible with TLS 1.3 and avoiding obsolete protocols such as SSL 2.0 and SSL 3.0.",
    "เป็นคำแนะนำเรื่องการเลือก TLS/Cipher Suite ไม่ได้กำหนดเกณฑ์วันหมดอายุ Certificate": "Guidance on TLS and cipher-suite selection; it does not set a certificate-expiry threshold.",
    "การประเมินช่องโหว่และการทดสอบเจาะระบบ": "Vulnerability assessment and penetration testing",
    "ภาคผนวก ข อธิบายการสแกนช่องโหว่และการทดสอบเจาะระบบเพื่อค้นหาจุดอ่อนของระบบเครือข่าย เครื่องบริการเว็บ และเว็บแอปพลิเคชัน": "Appendix B describes vulnerability scanning and penetration testing to identify weaknesses in networks, web servers, and web applications.",
    "สนับสนุนส่วน VA/PT ของรายการตรวจ ไม่ยืนยัน Asset inventory หรือ Third-party risk": "Supports the VA/PT portion of this check, not asset inventory or third-party risk.",
    "การออกแบบสถาปัตยกรรมเว็บไซต์อย่างมั่นคงปลอดภัย": "Secure website architecture design",
    "ภาคผนวก ข อธิบายการออกแบบสถาปัตยกรรมและการจัดวางส่วนประกอบของเว็บไซต์ร่วมกับมาตรการป้องกันเครือข่าย": "Appendix B describes website architecture and component placement alongside network protection measures.",
    "การออกแบบสถาปัตยกรรม — WAF และระบบเสริม": "Architecture design — WAF and supporting systems",
    "ภาคผนวก ข อธิบาย WAF, SIEM, XDR และ SOAR เป็นมาตรการเสริมสำหรับป้องกัน ตรวจจับ และตอบสนองต่อการโจมตี": "Appendix B describes WAF, SIEM, XDR, and SOAR as supplementary measures to prevent, detect, and respond to attacks.",
    "เป็นทางเลือกตามบริบทและทรัพยากร ไม่ใช่ข้อบังคับให้ติดตั้งทุกระบบ": "Optional according to context and resources; not a requirement to install every system.",
    "การพิสูจน์ตัวตนแบบหลายปัจจัยหรือ Digital ID": "Multi-factor authentication or Digital ID",
    "ภาคผนวก ข แนะนำให้พิจารณา Digital ID หรือ MFA เพื่อเพิ่มความมั่นคงปลอดภัยก่อนเข้าถึงทรัพยากรและระบบสำคัญ": "Appendix B recommends considering Digital ID or MFA to strengthen authentication before access to important resources and systems.",
    "รายละเอียดการตั้งค่าไฟร์วอลล์ขั้นต่ำ": "Minimum firewall configuration guidance",
    "ภาคผนวก ข แนะนำการกำหนดนโยบาย กฎกรองการจราจร การปฏิเสธเป็นค่าเริ่มต้น และการทบทวนการตั้งค่าไฟร์วอลล์": "Appendix B recommends security policies, traffic filtering rules, default denial, and firewall configuration review.",
    "การเผชิญเหตุเมื่อพบภัยคุกคามทางไซเบอร์": "Cyber incident response",
    "ภาคผนวก ข อธิบายวงจรการรับมือเหตุการณ์ ซึ่งรวมการเตรียมพร้อม การตรวจจับ การตอบสนอง และการฟื้นฟู": "Appendix B describes the incident-response lifecycle, including preparation, detection, response, and recovery."
  });

  Object.assign(EN, {
    "ช่วยได้โดยตรงด้วย response header": "Directly supported by adding a response header.",
    "ปรับ policy ให้ตรงกับ data-flow ของระบบ": "Adjust the policy to match the system data flow.",
    "อธิบาย syntax, context, status code และพารามิเตอร์ always สำหรับเพิ่ม response header ด้วย NGINX": "Explains the syntax, contexts, response status handling, and the always parameter for adding response headers with NGINX.",
    "อธิบายการจำกัด URL และข้อมูลที่ส่งใน Referer header พร้อมผลของ policy แต่ละระดับ": "Explains how URL information sent in the Referer header is restricted and the effect of each policy level.",
    "ช่วยได้โดยตรงเมื่อ NGINX เป็น TLS endpoint โดยปิด TLS รุ่นเก่า": "Directly supported when NGINX is the TLS endpoint by disabling legacy TLS versions.",
    "ตรวจว่า client ที่จำเป็นรองรับก่อน reload": "Verify that required clients support the selected TLS versions before reloading.",
    "ช่วย terminate TLS และโหลด certificate ได้ แต่ NGINX OSS ไม่ได้ออกหรือต่ออายุ certificate ให้เอง": "NGINX can terminate TLS and load certificates, but NGINX OSS does not issue or renew certificates by itself.",
    "ใช้ ACME/client หรือกระบวนการ PKI ภายนอก แล้วรัน nginx -t ก่อน reload": "Use an ACME client or external PKI process, then run nginx -t before reloading.",
    "ช่วยได้โดยตรงด้วย server block บน port 80 ที่ redirect URI เดิมไป HTTPS": "Directly supported with a port 80 server block that redirects the original URI to HTTPS.",
    "แทน example.go.th ด้วยชื่อระบบจริงและทดสอบทุก hostname": "Replace example.go.th with the actual hostname and test every hostname.",
    "ช่วยได้โดยตรงโดยเพิ่ม HSTS ใน HTTPS response": "Directly supported by adding HSTS to HTTPS responses.",
    "เปิด includeSubDomains หลังยืนยันว่า subdomain ทั้งหมดใช้ HTTPS แล้วเท่านั้น": "Enable includeSubDomains only after confirming that every subdomain supports HTTPS.",
    "ช่วยเพิ่ม CSP header ได้ แต่ policy ต้องออกแบบตาม resource และ flow ของแอป": "NGINX can add the CSP header, but the policy must be designed for the application's resources and flows.",
    "เริ่มทดสอบด้วย Content-Security-Policy-Report-Only และห้ามคัดลอก policy ไปใช้โดยไม่ทดสอบ": "Start with Content-Security-Policy-Report-Only and do not deploy a copied policy without testing.",
    "ช่วยจำกัด browser capabilities ผ่าน response header": "Restricts browser capabilities through a response header.",
    "เปิดเฉพาะ capability และ origin ที่แอปจำเป็นต้องใช้": "Allow only the capabilities and origins required by the application.",
    "ช่วยบรรเทาชั่วคราวด้วย CSP upgrade-insecure-requests แต่ควรแก้ URL ใน application/source เป็น HTTPS": "CSP upgrade-insecure-requests provides temporary mitigation, but application and source URLs should be changed to HTTPS.",
    "อย่าสร้าง CSP header ซ้ำหลายบรรทัดโดยไม่รวม policy และทดสอบผลกระทบก่อนใช้": "Do not emit duplicate CSP headers without consolidating the policy, and test the impact before enforcement.",
    "ช่วยลดการเปิดเผยเลขเวอร์ชันของ NGINX ได้": "Reduces disclosure of the NGINX version.",
    "NGINX OSS ยังส่งชื่อ Server: nginx ได้ตามปกติ; การซ่อน header ไม่ใช่การทดแทน patching": "NGINX OSS may still send Server: nginx; hiding the header is not a substitute for patching.",
    "ช่วยเติม Secure, HttpOnly และ SameSite ให้ cookie จาก proxied application ได้": "Can add Secure, HttpOnly, and SameSite attributes to cookies from a proxied application.",
    "ตรวจ cookie ที่ต้องใช้ cross-site ก่อนเลือก SameSite=Lax/Strict/None": "Review cookies that require cross-site use before selecting SameSite=Lax, Strict, or None.",
    "อธิบายการเลือก TLS version, cipher และการตั้งค่าการสื่อสาร HTTPS อย่างมั่นคงปลอดภัย": "Explains secure TLS version and cipher selection and HTTPS transport configuration.",
    "อธิบายบทบาท certificate, certificate chain และการยืนยันตัวตนของ HTTPS endpoint": "Explains certificates, certificate chains, and HTTPS endpoint authentication.",
    "อธิบาย redirect response และการเลือก status code; การ redirect ไม่ทดแทน HSTS": "Explains redirect responses and status-code selection; redirects do not replace HSTS.",
    "อธิบาย max-age, includeSubDomains และเหตุผลที่ต้องเปิดใช้หลัง HTTPS พร้อมทุก hostname แล้ว": "Explains max-age, includeSubDomains, and why HSTS should be enabled only after HTTPS is ready on every hostname.",
    "อธิบายว่า CSP จำกัดแหล่ง script, style, frame และ resource อื่นอย่างไร รวมถึงการเริ่มทดสอบด้วย Report-Only เพื่อลดความเสี่ยงที่หน้าเว็บเสีย": "Explains how CSP restricts script, style, frame, and other resource sources, including starting with Report-Only to reduce breakage risk.",
    "อธิบายว่า nosniff ป้องกัน MIME type sniffing อย่างไร และกรณีที่ browser จะบล็อก script หรือ stylesheet ที่มี Content-Type ไม่ถูกต้อง": "Explains how nosniff prevents MIME sniffing and when browsers block scripts or stylesheets with an incorrect Content-Type.",
    "อธิบายการอนุญาตหรือปิด browser features สำหรับหน้าเว็บและ iframe ตาม origin": "Explains allowing or disabling browser features for pages and iframes by origin.",
    "อธิบายการยกระดับ resource URL จาก HTTP เป็น HTTPS และข้อจำกัดว่าไม่ทดแทน HSTS หรือการแก้ URL ต้นทาง": "Explains upgrading resource URLs from HTTP to HTTPS and why this does not replace HSTS or correcting source URLs.",
    "อธิบายข้อมูล software ที่ Server header เปิดเผย; การซ่อนเวอร์ชันช่วยลดข้อมูลแต่ไม่ทดแทนการ patch": "Explains software information disclosed by the Server header; hiding versions reduces information but does not replace patching.",
    "อธิบาย Secure, HttpOnly, SameSite, อายุ และขอบเขต Domain/Path พร้อมผลด้าน XSS และ CSRF": "Explains Secure, HttpOnly, SameSite, lifetime, and Domain/Path scope, including XSS and CSRF implications.",
    "กำหนดตำแหน่ง รูปแบบ และเงื่อนไขการเขียน access log": "Defines the access-log destination, format, and write conditions.",
    "อนุญาตการเข้าถึงตาม address หรือ network ที่กำหนด โดยพิจารณากฎตามลำดับ": "Allows access from specified addresses or networks, evaluated in rule order.",
    "ปฏิเสธการเข้าถึงตาม address หรือ network ที่กำหนด โดยพิจารณากฎตามลำดับ": "Denies access from specified addresses or networks, evaluated in rule order.",
    "กำหนดไฟล์และระดับความรุนแรงขั้นต่ำของ error log": "Defines the error-log file and minimum severity level.",
    "กำหนด address และ port ที่ virtual server รับการเชื่อมต่อ": "Defines the address and port on which a virtual server accepts connections.",
    "เลือก configuration ตาม URI ของ request และอธิบายลำดับการจับคู่": "Selects configuration by request URI and defines matching precedence.",
    "กำหนดรูปแบบ access log และตัวแปรที่จะบันทึก": "Defines the access-log format and recorded variables.",
    "เพิ่ม ลบ หรือแก้ Secure, HttpOnly และ SameSite ของ Set-Cookie จาก upstream": "Adds, removes, or changes Secure, HttpOnly, and SameSite attributes on upstream Set-Cookie headers.",
    "ส่ง request ต่อไปยัง HTTP upstream และอธิบายผลของ URI ที่ระบุท้าย directive": "Proxies requests to an HTTP upstream and defines how a URI on the directive is applied.",
    "กำหนดหรือเขียนทับ request header ที่ส่งจาก NGINX ไปยัง upstream": "Sets or overrides request headers sent from NGINX to the upstream.",
    "หยุดประมวลผลแล้วตอบ status code หรือ redirect URL ที่กำหนด": "Stops processing and returns the specified status code or redirect URL.",
    "กำหนด virtual server ภายใน HTTP configuration": "Defines a virtual server in the HTTP configuration.",
    "กำหนดชื่อ host ที่ใช้เลือก virtual server": "Defines hostnames used to select a virtual server.",
    "ควบคุมการแสดงเลขเวอร์ชัน NGINX ในหน้า error และ Server response header": "Controls NGINX version disclosure in error pages and the Server response header.",
    "กำหนดไฟล์ certificate chain แบบ PEM และลำดับ certificate ที่ถูกต้อง": "Defines the PEM certificate-chain file and correct certificate order.",
    "กำหนดไฟล์ private key ของ certificate และข้อควรระวังในการอ่าน key": "Defines the certificate private-key file and key-access considerations.",
    "กำหนด TLS protocol versions ที่อนุญาตสำหรับ virtual server": "Defines the TLS protocol versions allowed for a virtual server.",
    "ช่วยสร้าง access/error log ได้บางส่วน แต่ retention, time sync, integrity และ SIEM ต้องจัดการภายนอก": "Can produce access and error logs, but retention, time synchronization, integrity, and SIEM must be handled externally.",
    "ใช้เป็น reverse proxy เพื่อแยก public endpoint จาก application ได้บางส่วน แต่ไม่แทน network segmentation": "Can act as a reverse proxy to separate the public endpoint from the application, but does not replace network segmentation.",
    "ช่วยจำกัด source IP ที่ HTTP layer ได้บางส่วน แต่ NGINX OSS ไม่ใช่ network firewall หรือ WAF": "Can restrict source IPs at the HTTP layer, but NGINX OSS is not a network firewall or WAF.",
    "ช่วยผลิต log สำหรับ monitoring ได้ แต่ไม่มี SIEM, alert workflow หรือ detection content ครบถ้วนในตัว": "Can produce monitoring logs, but does not include a complete SIEM, alert workflow, or detection content.",
    "เอกสาร directive อย่างเป็นทางการของ NGINX": "Official NGINX directive documentation.",
    "ต้องมี control และหลักฐานจากระบบที่เกี่ยวข้องเพิ่มเติม": "Additional controls and evidence from related systems are required.",
    "NGINX OSS ไม่สามารถทำให้ข้อนี้ผ่านได้โดยตรง ต้องใช้กระบวนการ เอกสาร หรือระบบควบคุมอื่น": "NGINX OSS cannot satisfy this requirement directly; processes, documentation, or other control systems are required."
  });

  function saved() {
    try { return localStorage.getItem(KEY); } catch (_) { return null; }
  }
  function remember(value) {
    try { localStorage.setItem(KEY, value); } catch (_) { /* session only */ }
  }
  function english(value) {

    var match = value.match(/^ไม่สามารถ resolve DNS ของ (.+) ได้$/);
    if (match) return "Could not resolve DNS for " + match[1];
    match = value.match(/^ไม่สามารถเชื่อมต่อ (.+):(\d+)$/);
    if (match) return "Could not connect to " + match[1] + ":" + match[2];

    if (EN[value]) return EN[value];
    var match = value.match(/^(.+) ถูกยกเลิกการแนะนำแล้วตาม RFC 8996$/);
    if (match) return match[1] + " is deprecated per RFC 8996";
    match = value.match(/^เข้าสู่ระบบเป็น\s+(.+)$/);
    if (match) return "Signed in as " + match[1];
    match = value.match(/^ตรวจเมื่อ\s+(.+)\s+·\s+([\d.]+)\s+วินาที\s+·\s+(.+)$/);
    if (match) return "Assessed " + match[1] + " · " + match[2] + " seconds · " + match[3];
    match = value.match(/^ตรวจเมื่อ\s+(.+)\s+·\s+ระยะเวลา\s+([\d.]+)\s+วินาที$/);
    if (match) return "Assessed " + match[1] + " · Duration " + match[2] + " seconds";
    match = value.match(/^พบ Pass\s+(\d+)\s+ข้อ, Gap\s+(\d+)\s+ข้อ, ข้อเสนอแนะ\s+(\d+)\s+ข้อ และหัวข้อที่ต้องตรวจหลักฐาน\s+(\d+)\s+ข้อ$/);
    if (match) return "Pass " + match[1] + ", Gap " + match[2] + ", recommendations " + match[3] + ", and " + match[4] + " evidence-review items.";
    match = value.match(/^ยืนยันหลักฐานแล้ว\s+(\d+)\s+จาก\s+(\d+)\s+ข้อ/);
    if (match) return "Evidence confirmed for " + match[1] + " of " + match[2] + " items";
    match = value.match(/^ยังไม่ได้ยืนยันหลักฐาน\s+(\d+)\s+ข้อ$/);
    if (match) return match[1] + " items still require evidence confirmation";
    match = value.match(/^(\d+)\s+รายการ$/);
    if (match) return match[1] + " records";
    match = value.match(/^(-?\d+)\s+วัน$/);
    if (match) return match[1] + " days";
    match = value.match(/^Certificate เหลืออายุ\s+(-?\d+)\s+วัน$/);
    if (match) return "Certificate expires in " + match[1] + " days.";
    match = value.match(/^ผลตรวจบางส่วน:\s+ตรวจสอบ Certificate ไม่ผ่าน\s+\((.+)\)\s+จึงไม่ได้ตรวจ HTTP headers, redirects, HTML และ Web infrastructure$/);
    if (match) return "Partial report: certificate verification failed (" + (EN[match[1]] || match[1]) + "), so HTTP headers, redirects, HTML, and web infrastructure were not assessed.";
    match = value.match(/^ไม่ผ่าน\s+\((.+)\)$/);
    if (match) return "Failed (" + (EN[match[1]] || match[1]) + ")";
    match = value.match(/^ตรวจสอบ Certificate ไม่ผ่าน:\s+(.+)$/);
    if (match) return "Certificate verification failed: " + (EN[match[1]] || match[1]);
    match = value.match(/^พบการรองรับ\s+(.+)$/);
    if (match) return "Supported legacy versions detected: " + match[1];
    match = value.match(/^HTTPS ตอบ\s+(\d+); Final URI:\s+(.+)$/);
    if (match) return "HTTPS returned " + match[1] + "; Final URI: " + match[2];
    match = value.match(/^HTTP\s+(\d+); Server ส่ง content ผ่าน plaintext HTTP$/);
    if (match) return "HTTP " + match[1] + "; the server returned content over plaintext HTTP.";
    match = value.match(/^HTTP\s+(\d+); URI นี้ไม่ให้ content ผ่าน HTTP$/);
    if (match) return "HTTP " + match[1] + "; this URI did not serve content over HTTP.";
    match = value.match(/^ไม่พบ\s+([^ ]+)\s+ใน response$/);
    if (match) return match[1] + " was not present in the response.";
    match = value.match(/^Cookie ขาด attribute:\s+(.+)$/);
    if (match) return "Cookie is missing attributes: " + match[1];
    match = value.match(/^พบ resource แบบ HTTP\s+(\d+)\s+รายการ$/);
    if (match) return match[1] + " HTTP resources were found.";
    match = value.match(/^ข้อความอ้างอิงทั้งข้อ\s+\((\d+)\)$/);
    if (match) return "Full requirement text (" + match[1] + ")";
    match = value.match(/^DGA\s+ข้อ\s+([\d.]+(?:\s+\(\d+\))?):$/);
    if (match) return "DGA clause " + match[1] + ":";
    match = value.match(/^↳\s*อ้างอิงต่อจาก\s+WSS\s+ข้อ\s+(.+)$/);
    if (match) return "↳ Referenced from WSS clause " + match[1];
    match = value.match(/^อ้างถึง\s+DGA\s+ข้อ\s+(.+)\s+—\s+แสดงไว้ในกรอบเดียวกันด้านล่าง$/);
    if (match) return "Referenced DGA clause " + match[1] + " — shown in the box below";
    match = value.match(/^อ้างผ่าน\s+(.+)$/);
    if (match) return "Referenced via " + match[1];
    match = value.match(/^(.+)\s+—\s+ข้อ\s+([\d.]+)$/);
    if (match) return (EN[match[1]] || match[1]) + " — Clause " + match[2];
    match = value.match(/^([A-Za-z0-9_-]+)\s+—\s+(.+)$/);
    if (match) return match[1] + " — " + (EN[match[2]] || match[2]);
    match = value.match(/^สแกนเมื่อ\s+(.+)$/);
    if (match) return "Scanned " + match[1];
    return value;
  }
  function translate(value) { return language === "en" ? english(value) : value; }

  function translateText(node) {
    if (!node || !node.nodeValue || !node.parentElement) return;
    if (node.parentElement.closest("code, pre, script, style")) return;
    var raw = node.nodeValue;
    var trimmed = raw.trim();
    if (!trimmed) return;
    var source = originalText.get(node) || trimmed.replace(/\s+/g, " ");
    var translated = english(source);
    if (!originalText.has(node) && translated !== source) originalText.set(node, source);
    if (translated === source) return;
    var next = language === "en" ? translated : source;
    var replaced = raw.replace(trimmed, next);
    if (node.nodeValue !== replaced) node.nodeValue = replaced;
  }

  function translateAttrs(element) {
    if (!element || element.nodeType !== 1) return;
    var attrs = originalAttrs.get(element) || {};
    ["aria-label", "title", "placeholder"].forEach(function (name) {
      var value = element.getAttribute(name);
      if (!value) return;
      var source = attrs[name] || value;
      if (!EN[source]) return;
      attrs[name] = source;
      element.setAttribute(name, language === "en" ? EN[source] : source);
    });
    originalAttrs.set(element, attrs);
  }

  function walk(root) {
    if (!root) return;
    if (root.nodeType === 3) { translateText(root); return; }
    if (root.nodeType !== 1 && root.nodeType !== 9) return;
    if (root.nodeType === 1) translateAttrs(root);
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    var node;
    while ((node = walker.nextNode())) translateText(node);
    if (root.querySelectorAll) {
      var elements = root.querySelectorAll("[aria-label], [title], [placeholder]");
      for (var i = 0; i < elements.length; i++) translateAttrs(elements[i]);
    }
  }

  function syncButtons() {
    var buttons = document.querySelectorAll("[data-language-toggle]");
    for (var i = 0; i < buttons.length; i++) {
      var label = language === "th" ? "EN" : "ไทย";
      var aria = language === "th" ? "Switch to English" : "เปลี่ยนเป็นภาษาไทย";
      var title = language === "th" ? "English" : "ภาษาไทย";
      if (buttons[i].textContent !== label) buttons[i].textContent = label;
      if (buttons[i].getAttribute("aria-label") !== aria) buttons[i].setAttribute("aria-label", aria);
      if (buttons[i].getAttribute("title") !== title) buttons[i].setAttribute("title", title);
    }
  }

  function apply(next, persist) {
    language = next === "en" ? "en" : "th";
    document.documentElement.lang = language;
    if (persist) remember(language);
    walk(document.body);
    syncButtons();
    document.dispatchEvent(new CustomEvent("wss:languagechange", {detail: {language: language}}));
  }

  language = saved() === "en" ? "en" : (window.location.hostname.startsWith("pqc.") ? "en" : "th");
  document.documentElement.lang = language;
  document.addEventListener("DOMContentLoaded", function () {
    walk(document.body);
    syncButtons();
    document.addEventListener("click", function (event) {
      if (!event.target.closest("[data-language-toggle]")) return;
      apply(language === "th" ? "en" : "th", true);
    });
    observer = new MutationObserver(function (changes) {
      for (var i = 0; i < changes.length; i++) {
        if (changes[i].type === "characterData") translateText(changes[i].target);
        for (var j = 0; j < changes[i].addedNodes.length; j++) walk(changes[i].addedNodes[j]);
      }
      syncButtons();
    });
    observer.observe(document.body, {childList: true, characterData: true, subtree: true});
  });

  window.WSSI18n = {getLanguage: function () { return language; }, translate: translate, apply: apply, walk: walk};
  window.tr = function (k) { return language === "en" ? translate(k) : k; };
}());

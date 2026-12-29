/**
 * LuxeStay Hotel Service & Partner CDN Portal
 * Connects directly to AWS S3 Ingest -> Gatekeeper Lambda -> DynamoDB -> Prod S3 / CloudFront
 */

const HOTEL_STATE = {
    theme: localStorage.getItem('gk_theme') || 'dark',
    view: 'owner',
    aws: JSON.parse(localStorage.getItem('gk_aws_config') || JSON.stringify({
        accessKeyId: '',
        secretAccessKey: '',
        region: 'ap-south-1',
        ingestBucket: '',
        prodBucket: '',
        quarantineBucket: '',
        cloudFrontDomain: '',
        immuneEndpointUrl: ''
    })),
    uploads: JSON.parse(localStorage.getItem('ls_hotel_uploads') || '[]'),
    rooms: JSON.parse(localStorage.getItem('ls_hotel_rooms') || '[]'),
    widgets: JSON.parse(localStorage.getItem('ls_hotel_widgets') || '[]'),
    selectedRoomFile: null,
    selectedWidgetFile: null,
    activeBookingRoom: null
};

// Default curated starter rooms on the storefront
const DEFAULT_ROOMS = [
    {
        id: 'starter-1',
        title: 'Skyline Glass Penthouse',
        price: 420,
        badge: 'VERIFIED CLEAN • CLOUDFRONT',
        imageUrl: 'https://images.unsplash.com/photo-1582719478250-c89cae4dc85b?auto=format&fit=crop&w=900&q=80',
        s3Key: 'starter/penthouse.jpg',
        isStarter: true
    },
    {
        id: 'starter-2',
        title: 'Emerald Lagoon Villa',
        price: 340,
        badge: 'VERIFIED CLEAN • CLOUDFRONT',
        imageUrl: 'https://images.unsplash.com/photo-1590490360182-c33d57733427?auto=format&fit=crop&w=900&q=80',
        s3Key: 'starter/villa.jpg',
        isStarter: true
    },
    {
        id: 'starter-3',
        title: 'Azure Oceanfront Suite',
        price: 265,
        badge: 'VERIFIED CLEAN • CLOUDFRONT',
        imageUrl: 'https://images.unsplash.com/photo-1566073771259-6a8506099945?auto=format&fit=crop&w=900&q=80',
        s3Key: 'starter/ocean_suite.jpg',
        isStarter: true
    }
];

let s3 = null;
let ddb = null;

// ==============================================================================
// 1. AWS SDK INITIALIZATION & THEME
// ==============================================================================
function initAws() {
    // Re-read shared config from SOC Dashboard if updated
    const sharedCfg = localStorage.getItem('gk_aws_config');
    if (sharedCfg) {
        HOTEL_STATE.aws = JSON.parse(sharedCfg);
    }

    if (HOTEL_STATE.aws.accessKeyId && HOTEL_STATE.aws.secretAccessKey) {
        AWS.config.update({
            accessKeyId: HOTEL_STATE.aws.accessKeyId,
            secretAccessKey: HOTEL_STATE.aws.secretAccessKey,
            region: HOTEL_STATE.aws.region || 'ap-south-1'
        });
        s3 = new AWS.S3();
        ddb = new AWS.DynamoDB.DocumentClient();
        updateAwsBadge(true);
    } else {
        s3 = null;
        ddb = null;
        updateAwsBadge(false);
    }
}

function updateAwsBadge(connected) {
    const textEl = document.getElementById('awsStatusText');
    const pingEl = document.getElementById('awsStatusPing');
    const dotEl = document.getElementById('awsStatusDot');

    if (connected) {
        textEl.innerHTML = `AWS: <strong class="text-emerald-400">Live Connected</strong>`;
        pingEl.className = 'animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75';
        dotEl.className = 'relative inline-flex rounded-full h-2 w-2 bg-emerald-500';
    } else {
        textEl.innerHTML = `AWS: <strong class="text-amber-400">Configure</strong>`;
        pingEl.className = 'animate-ping absolute inline-flex h-full w-full rounded-full bg-amber-400 opacity-75';
        dotEl.className = 'relative inline-flex rounded-full h-2 w-2 bg-amber-500';
    }
}

function applyTheme(theme) {
    const html = document.documentElement;
    const icon = document.getElementById('themeIcon');
    if (theme === 'light') {
        html.classList.remove('dark');
        html.classList.add('light');
        if (icon) icon.className = 'fa-solid fa-moon text-indigo-600 text-sm';
    } else {
        html.classList.remove('light');
        html.classList.add('dark');
        if (icon) icon.className = 'fa-solid fa-sun text-amber-400 text-sm';
    }
    localStorage.setItem('gk_theme', theme);
    HOTEL_STATE.theme = theme;
}

document.getElementById('themeToggle').addEventListener('click', () => {
    applyTheme(HOTEL_STATE.theme === 'dark' ? 'light' : 'dark');
});

function switchHotelView(viewName) {
    HOTEL_STATE.view = viewName;
    document.querySelectorAll('.hotel-view').forEach(el => el.classList.add('hidden'));
    document.querySelectorAll('.nav-pill').forEach(btn => btn.classList.remove('active'));

    const target = document.getElementById(`view-${viewName}`);
    const btn = document.getElementById(`navBtn-${viewName}`);
    if (target) target.classList.remove('hidden');
    if (btn) btn.classList.add('active');

    if (viewName === 'guest') {
        renderGuestStorefront();
        executeActiveHotelWidgets(false);
    } else {
        renderUploadHistory();
    }
}

// ==============================================================================
// 2. AWS SETTINGS MODAL
// ==============================================================================
function openAwsSettingsModal() {
    document.getElementById('cfgAccessKey').value = HOTEL_STATE.aws.accessKeyId || '';
    document.getElementById('cfgSecretKey').value = HOTEL_STATE.aws.secretAccessKey || '';
    document.getElementById('cfgRegion').value = HOTEL_STATE.aws.region || 'ap-south-1';
    document.getElementById('cfgIngestBucket').value = HOTEL_STATE.aws.ingestBucket || '';
    document.getElementById('cfgProdBucket').value = HOTEL_STATE.aws.prodBucket || '';
    document.getElementById('cfgQuarantineBucket').value = HOTEL_STATE.aws.quarantineBucket || '';
    document.getElementById('cfgCloudFrontDomain').value = HOTEL_STATE.aws.cloudFrontDomain || '';
    const immuneInput = document.getElementById('cfgImmuneEndpointUrl');
    if (immuneInput) immuneInput.value = HOTEL_STATE.aws.immuneEndpointUrl || '';
    document.getElementById('awsSettingsModal').classList.remove('hidden');
}

function closeAwsSettingsModal() {
    document.getElementById('awsSettingsModal').classList.add('hidden');
}

function saveAwsSettings() {
    const existing = JSON.parse(localStorage.getItem('gk_aws_config') || '{}');
    const immuneInput = document.getElementById('cfgImmuneEndpointUrl');
    HOTEL_STATE.aws = {
        ...existing,
        accessKeyId: document.getElementById('cfgAccessKey').value.trim(),
        secretAccessKey: document.getElementById('cfgSecretKey').value.trim(),
        region: document.getElementById('cfgRegion').value.trim() || 'ap-south-1',
        ingestBucket: document.getElementById('cfgIngestBucket').value.trim(),
        prodBucket: document.getElementById('cfgProdBucket').value.trim(),
        quarantineBucket: document.getElementById('cfgQuarantineBucket').value.trim(),
        cloudFrontDomain: document.getElementById('cfgCloudFrontDomain').value.trim(),
        immuneEndpointUrl: immuneInput ? immuneInput.value.trim() : (existing.immuneEndpointUrl || '')
    };
    localStorage.setItem('gk_aws_config', JSON.stringify(HOTEL_STATE.aws));
    initAws();
    closeAwsSettingsModal();
}

// ==============================================================================
// 3. FILE SELECTION HANDLERS (BINARY-SAFE)
// ==============================================================================
function setupDropZone(zoneId, inputId, kind) {
    const zone = document.getElementById(zoneId);
    const input = document.getElementById(inputId);

    zone.addEventListener('click', () => input.click());
    zone.addEventListener('dragover', (e) => {
        e.preventDefault();
        zone.classList.add('border-amber-400');
    });
    zone.addEventListener('dragleave', () => {
        zone.classList.remove('border-amber-400');
    });
    zone.addEventListener('drop', (e) => {
        e.preventDefault();
        zone.classList.remove('border-amber-400');
        if (e.dataTransfer.files.length > 0) {
            selectFileForUpload(e.dataTransfer.files[0], kind);
        }
    });
    input.addEventListener('change', (e) => {
        if (e.target.files.length > 0) {
            selectFileForUpload(e.target.files[0], kind);
        }
    });
}

function selectFileForUpload(file, kind) {
    const reader = new FileReader();
    reader.onload = (ev) => {
        const bytes = new Uint8Array(ev.target.result);
        const fileObj = {
            file,
            name: file.name,
            size: file.size,
            type: file.type || guessContentType(file.name),
            bytes,
            previewDataUrl: null
        };

        if (kind === 'room') {
            HOTEL_STATE.selectedRoomFile = fileObj;
            document.getElementById('roomSelectedLabel').innerText = file.name;
            document.getElementById('roomSelectedMeta').innerText = `${file.size} bytes • Ready to upload to Gatekeeper`;
            if (!document.getElementById('roomTitleInput').value.trim()) {
                document.getElementById('roomTitleInput').value = file.name.replace(/\.[^.]+$/, '').replace(/[_-]+/g, ' ');
            }
            if (file.type.startsWith('image/')) {
                const urlReader = new FileReader();
                urlReader.onload = (u) => { fileObj.previewDataUrl = u.target.result; };
                urlReader.readAsDataURL(file);
            }
        } else {
            HOTEL_STATE.selectedWidgetFile = fileObj;
            document.getElementById('widgetSelectedLabel').innerText = file.name;
            document.getElementById('widgetSelectedMeta').innerText = `${file.size} bytes • Ready for security scan`;
            if (!document.getElementById('widgetTitleInput').value.trim()) {
                document.getElementById('widgetTitleInput').value = file.name.replace(/\.[^.]+$/, '').replace(/[_-]+/g, ' ');
            }
        }
    };
    reader.readAsArrayBuffer(file);
}

function guessContentType(filename) {
    const lower = filename.toLowerCase();
    if (lower.endsWith('.png')) return 'image/png';
    if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
    if (lower.endsWith('.webp')) return 'image/webp';
    if (lower.endsWith('.gif')) return 'image/gif';
    if (lower.endsWith('.svg')) return 'image/svg+xml';
    if (lower.endsWith('.js')) return 'application/javascript';
    if (lower.endsWith('.html') || lower.endsWith('.htm')) return 'text/html';
    if (lower.endsWith('.css')) return 'text/css';
    if (lower.endsWith('.json')) return 'application/json';
    return 'application/octet-stream';
}

async function computeSha256Bytes(uint8) {
    const hashBuffer = await crypto.subtle.digest('SHA-256', uint8);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

// ==============================================================================
// 4. LIVE AWS UPLOAD & PIPELINE TRACKING
// ==============================================================================
async function uploadHotelAsset(kind) {
    initAws();
    if (!s3 || !HOTEL_STATE.aws.accessKeyId || !HOTEL_STATE.aws.ingestBucket) {
        alert("⚠️ Please configure your AWS Credentials and Bucket Names first so uploads go through the live AWS Gatekeeper pipeline.");
        openAwsSettingsModal();
        return;
    }

    const selected = kind === 'room' ? HOTEL_STATE.selectedRoomFile : HOTEL_STATE.selectedWidgetFile;
    if (!selected) {
        alert(`Please select or drag a ${kind === 'room' ? 'room image' : 'widget file'} first!`);
        return;
    }

    const title = kind === 'room'
        ? (document.getElementById('roomTitleInput').value.trim() || selected.name)
        : (document.getElementById('widgetTitleInput').value.trim() || selected.name);
    const extraMeta = kind === 'room'
        ? { price: Number(document.getElementById('roomPriceInput').value) || 249 }
        : { category: document.getElementById('widgetCategoryInput').value };

    const btn = document.getElementById(kind === 'room' ? 'uploadRoomBtn' : 'uploadWidgetBtn');
    const origBtnHtml = btn.innerHTML;
    btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i><span>UPLOADING & VERIFYING...</span>`;
    btn.disabled = true;

    const s3Key = selected.name;
    const ingestBucket = HOTEL_STATE.aws.ingestBucket;
    const prodBucket = HOTEL_STATE.aws.prodBucket;

    try {
        // 1. Upload raw binary file directly to S3 Ingest
        await s3.putObject({
            Bucket: ingestBucket,
            Key: s3Key,
            Body: selected.bytes,
            ContentType: selected.type
        }).promise();

        // 2. Wait for AWS Lambda to consume from S3 Ingest
        for (let i = 0; i < 18; i++) {
            await new Promise(r => setTimeout(r, 600));
            try {
                await s3.headObject({ Bucket: ingestBucket, Key: s3Key }).promise();
            } catch (err) {
                if (err.code === 'NotFound' || err.statusCode === 404) break;
            }
        }

        // 3. Query DynamoDB Gatekeeper-EvidenceMetadata by SHA-256
        const sha256 = await computeSha256Bytes(selected.bytes);

        let evRecord = null;
        for (let j = 0; j < 12; j++) {
            await new Promise(r => setTimeout(r, 650));
            try {
                const qRes = await ddb.query({
                    TableName: "Gatekeeper-EvidenceMetadata",
                    KeyConditionExpression: "file_hash = :h",
                    ExpressionAttributeValues: { ":h": sha256 },
                    ScanIndexForward: false,
                    Limit: 1
                }).promise();
                if (qRes.Items && qRes.Items.length > 0 && qRes.Items[0].status !== 'ACQUIRED') {
                    evRecord = qRes.Items[0];
                    break;
                }
            } catch (e) { /* keep polling */ }
        }

        // Fallback: check Prod bucket directly if DynamoDB query was delayed
        let inProd = false;
        if (prodBucket) {
            try {
                await s3.headObject({ Bucket: prodBucket, Key: s3Key }).promise();
                inProd = true;
            } catch (e) { inProd = false; }
        }

        const finalStatus = evRecord ? evRecord.status : (inProd ? 'PROMOTED_CLEAN' : 'BLOCKED_MALICIOUS');
        const riskScore = evRecord && evRecord.risk_score !== undefined
            ? Number(evRecord.risk_score)
            : (inProd ? 0 : 90);
        const findings = evRecord && Array.isArray(evRecord.findings) ? evRecord.findings : [];
        const caseId = evRecord ? evRecord.case_id : null;

        // 4. Handle routing & single clean popup
        if (finalStatus === 'PROMOTED_CLEAN' || (inProd && riskScore <= 29)) {
            const cdnUrl = HOTEL_STATE.aws.cloudFrontDomain
                ? `https://${HOTEL_STATE.aws.cloudFrontDomain}/${encodeURIComponent(s3Key)}`
                : (selected.previewDataUrl || '');

            if (kind === 'room') {
                HOTEL_STATE.rooms.unshift({
                    id: `room-${Date.now()}`,
                    title,
                    price: extraMeta.price,
                    badge: `SCORE ${riskScore}/100 • CLOUDFRONT LIVE`,
                    imageUrl: cdnUrl || selected.previewDataUrl || 'https://images.unsplash.com/photo-1582719478250-c89cae4dc85b?auto=format&fit=crop&w=900&q=80',
                    fallbackUrl: selected.previewDataUrl || '',
                    s3Key,
                    sha256
                });
                localStorage.setItem('ls_hotel_rooms', JSON.stringify(HOTEL_STATE.rooms));
            } else {
                CSP_TRACKER.handledKeys.delete(s3Key);
                const scriptText = s3Key.toLowerCase().endsWith('.js')
                    ? new TextDecoder().decode(selected.bytes)
                    : '';
                HOTEL_STATE.widgets.unshift({
                    id: `widget-${Date.now()}`,
                    title,
                    category: extraMeta.category,
                    s3Key,
                    cdnUrl,
                    scriptText,
                    sha256,
                    status: 'ACTIVE',
                    score: riskScore
                });
                localStorage.setItem('ls_hotel_widgets', JSON.stringify(HOTEL_STATE.widgets));
            }

            alert(`✅ "${s3Key}" uploaded and published to the Guest Booking Site!`);
        } else if (finalStatus === 'QUARANTINED_SUSPICIOUS' || (riskScore >= 30 && riskScore <= 69)) {
            alert(`⚠️ File upload warning: "${s3Key}" was quarantined for security review.`);
        } else {
            alert(`❌ File upload error: "${s3Key}" was rejected due to malicious content.`);
        }

        // Save to Hotel Upload Ledger
        HOTEL_STATE.uploads.unshift({
            timestamp: new Date().toISOString(),
            kind,
            title,
            filename: s3Key,
            sha256,
            riskScore,
            status: finalStatus,
            caseId,
            findings,
            extraMeta,
            previewDataUrl: selected.previewDataUrl || ''
        });
        localStorage.setItem('ls_hotel_uploads', JSON.stringify(HOTEL_STATE.uploads));

        renderUploadHistory();
        updateStats();

    } catch (err) {
        console.error('Hotel upload pipeline error:', err);
        alert(`Upload Error: ${err.message}\n\nMake sure S3 Ingest CORS allows PUT/HEAD from the browser.`);
    } finally {
        btn.innerHTML = origBtnHtml;
        btn.disabled = false;
    }
}

function resetHpSteps() {
    for (let i = 1; i <= 4; i++) {
        document.getElementById(`hpStep-${i}`).className = 'p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1';
        document.getElementById(`hpIcon-${i}`).className = 'fa-solid fa-clock text-slate-600';
        document.getElementById(`hpMsg-${i}`).innerText = 'Waiting...';
    }
}

function setHpStep(num, state, msg) {
    const step = document.getElementById(`hpStep-${num}`);
    const icon = document.getElementById(`hpIcon-${num}`);
    const text = document.getElementById(`hpMsg-${num}`);
    text.innerText = msg;

    if (state === 'active') {
        step.className = 'p-3 rounded-xl bg-cyan-950/30 border border-cyan-500/60 space-y-1';
        icon.className = 'fa-solid fa-spinner fa-spin text-cyan-400';
    } else if (state === 'complete') {
        step.className = 'p-3 rounded-xl bg-emerald-950/20 border border-emerald-500/50 space-y-1';
        icon.className = 'fa-solid fa-circle-check text-emerald-400';
    } else if (state === 'warn') {
        step.className = 'p-3 rounded-xl bg-amber-950/25 border border-amber-500/50 space-y-1';
        icon.className = 'fa-solid fa-triangle-exclamation text-amber-400';
    } else if (state === 'block') {
        step.className = 'p-3 rounded-xl bg-rose-950/25 border border-rose-500/50 space-y-1';
        icon.className = 'fa-solid fa-ban text-rose-400';
    }
}

function renderSecurityBanner(tier, info) {
    const box = document.getElementById('hotelSecurityAlertBox');
    box.classList.remove('hidden');

    const findingsHtml = info.findings && info.findings.length > 0
        ? `<ul class="space-y-1 text-xs font-mono mt-2">${info.findings.map(f => `<li>• ${f}</li>`).join('')}</ul>`
        : '';

    if (tier === 'clean') {
        box.className = 'rounded-2xl border p-5 space-y-2 bg-emerald-950/25 border-emerald-500/40 text-emerald-200';
        box.innerHTML = `
            <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="font-bold text-sm flex items-center gap-2 text-emerald-400">
                    <i class="fa-solid fa-circle-check"></i> APPROVED & PUBLISHED TO GUEST STOREFRONT (Threat Score: ${info.riskScore}/100)
                </div>
                <button onclick="switchHotelView('guest')" class="px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold">
                    View Live on Guest Site <i class="fa-solid fa-arrow-right ml-1"></i>
                </button>
            </div>
            <p class="text-xs text-slate-300">Asset <strong>${info.filename}</strong> (SHA-256: <code>${info.sha256.substring(0, 16)}...</code>) passed all 4 Gatekeeper inspection phases, was stamped with an Origin Seal, promoted to Production S3, and invalidated on CloudFront.</p>
        `;
    } else if (tier === 'quarantine') {
        box.className = 'rounded-2xl border p-5 space-y-2 bg-amber-950/25 border-amber-500/45 text-amber-200';
        box.innerHTML = `
            <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="font-bold text-sm flex items-center gap-2 text-amber-400">
                    <i class="fa-solid fa-triangle-exclamation"></i> SECURITY WARNING: ASSET QUARANTINED (Threat Score: ${info.riskScore}/100)
                </div>
                <a href="../dashboard/index.html" target="_blank" class="px-3 py-1.5 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-xs font-bold">
                    Review in SOC Dashboard <i class="fa-solid fa-arrow-up-right-from-square ml-1"></i>
                </a>
            </div>
            <p class="text-xs text-slate-300">Suspicious behavior detected in <strong>${info.filename}</strong>. It has been blocked from the live Guest Booking site and isolated in Quarantine (${info.caseId || 'Case opened'}) awaiting SOC Analyst approval.</p>
            ${findingsHtml}
        `;
    } else {
        box.className = 'rounded-2xl border p-5 space-y-2 bg-rose-950/30 border-rose-500/50 text-rose-200';
        box.innerHTML = `
            <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="font-bold text-sm flex items-center gap-2 text-rose-400">
                    <i class="fa-solid fa-skull-crossbones"></i> CRITICAL SECURITY BLOCK: UPLOAD REJECTED (Threat Score: ${info.riskScore}/100)
                </div>
                <a href="../dashboard/index.html" target="_blank" class="px-3 py-1.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold">
                    Inspect Incident in SOC Dashboard <i class="fa-solid fa-arrow-up-right-from-square ml-1"></i>
                </a>
            </div>
            <p class="text-xs text-slate-300">Malicious threat detected in <strong>${info.filename}</strong>! Promotion to Production S3 was permanently blocked, the file was locked in Quarantine Evidence Store, its hash was blacklisted in Threat Intel IOCs, and an urgent SNS email alert was dispatched.</p>
            ${findingsHtml}
        `;
    }
}

// ==============================================================================
// 5. LIVE SYNC WITH PRODUCTION S3 (HANDLES ANALYST APPROVALS FROM DASHBOARD)
// ==============================================================================
async function refreshHotelAssetsFromProd() {
    initAws();
    if (!s3 || !HOTEL_STATE.aws.prodBucket) {
        renderGuestStorefront();
        renderUploadHistory();
        return;
    }

    const prodBucket = HOTEL_STATE.aws.prodBucket;
    let updated = false;

    for (const item of HOTEL_STATE.uploads) {
        if (item.status === 'QUARANTINED_SUSPICIOUS') {
            try {
                await s3.headObject({ Bucket: prodBucket, Key: item.filename }).promise();
                // Analyst approved it in the SOC Dashboard!
                item.status = 'PROMOTED_CLEAN';
                item.riskScore = 0;
                updated = true;

                const cdnUrl = HOTEL_STATE.aws.cloudFrontDomain
                    ? `https://${HOTEL_STATE.aws.cloudFrontDomain}/${encodeURIComponent(item.filename)}`
                    : '';

                if (item.kind === 'room' && !HOTEL_STATE.rooms.some(r => r.s3Key === item.filename)) {
                    HOTEL_STATE.rooms.unshift({
                        id: `room-${Date.now()}`,
                        title: item.title,
                        price: item.extraMeta?.price || 249,
                        badge: 'ANALYST APPROVED • CLOUDFRONT LIVE',
                        imageUrl: cdnUrl || item.previewDataUrl || '',
                        fallbackUrl: item.previewDataUrl || '',
                        s3Key: item.filename,
                        sha256: item.sha256
                    });
                } else if (item.kind === 'widget' && !HOTEL_STATE.widgets.some(w => w.s3Key === item.filename)) {
                    HOTEL_STATE.widgets.unshift({
                        id: `widget-${Date.now()}`,
                        title: item.title,
                        category: item.extraMeta?.category || 'Property Widget',
                        s3Key: item.filename,
                        cdnUrl,
                        sha256: item.sha256,
                        status: 'ANALYST APPROVED',
                        score: item.riskScore
                    });
                }
            } catch (e) { /* Still in quarantine or rejected */ }
        }
    }

    if (updated) {
        localStorage.setItem('ls_hotel_uploads', JSON.stringify(HOTEL_STATE.uploads));
        localStorage.setItem('ls_hotel_rooms', JSON.stringify(HOTEL_STATE.rooms));
        localStorage.setItem('ls_hotel_widgets', JSON.stringify(HOTEL_STATE.widgets));
    }

    renderUploadHistory();
    renderGuestStorefront();
    updateStats();
}

// ==============================================================================
// 6. RENDERING: UPLOAD HISTORY & GUEST STOREFRONT
// ==============================================================================
function renderUploadHistory() {
    const tbody = document.getElementById('hotelUploadHistoryBody');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (HOTEL_STATE.uploads.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="p-8 text-center text-slate-500">No uploads yet. Upload a room photo or widget above to trigger the live Gatekeeper pipeline!</td></tr>`;
        return;
    }

    HOTEL_STATE.uploads.forEach(u => {
        let badge = `<span class="px-2.5 py-1 rounded-full text-[10px] font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">PUBLISHED ON CDN</span>`;
        if (u.status === 'QUARANTINED_SUSPICIOUS') {
            badge = `<span class="px-2.5 py-1 rounded-full text-[10px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/30">QUARANTINED (${u.caseId || 'REVIEW'})</span>`;
        } else if (u.status === 'QUARANTINED_CSP_RUNTIME') {
            badge = `<span class="px-2.5 py-1 rounded-full text-[10px] font-bold bg-purple-500/20 text-purple-300 border border-purple-500/40">CSP QUARANTINED (${u.caseId || 'RUNTIME'})</span>`;
        } else if (u.status === 'BLOCKED_MALICIOUS') {
            badge = `<span class="px-2.5 py-1 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">BLOCKED (MALICIOUS)</span>`;
        }

        tbody.innerHTML += `
            <tr class="hover:bg-slate-800/40">
                <td class="p-4 text-slate-400">${new Date(u.timestamp).toLocaleTimeString()}</td>
                <td class="p-4 font-bold text-white">${u.title} <span class="text-[10px] text-slate-400 font-normal">(${u.kind})</span></td>
                <td class="p-4 text-cyan-400">${u.filename}</td>
                <td class="p-4 text-center font-bold">${u.riskScore}/100</td>
                <td class="p-4">${badge}</td>
                <td class="p-4 text-right">
                    <a href="../dashboard/index.html" target="_blank" class="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs">
                        View in SOC <i class="fa-solid fa-arrow-up-right-from-square ml-1 text-[10px]"></i>
                    </a>
                </td>
            </tr>
        `;
    });
}

function renderGuestStorefront() {
    const roomsGrid = document.getElementById('guestRoomsGrid');
    const widgetsGrid = document.getElementById('guestWidgetsGrid');
    const query = (document.getElementById('guestSearchInput')?.value || '').toLowerCase();

    const allRooms = [...HOTEL_STATE.rooms, ...DEFAULT_ROOMS].filter(r =>
        r.title.toLowerCase().includes(query) || r.s3Key.toLowerCase().includes(query)
    );

    roomsGrid.innerHTML = '';
    allRooms.forEach(room => {
        const fallbackAttr = room.fallbackUrl ? `onerror="this.onerror=null;this.src='${room.fallbackUrl}';"` : '';
        roomsGrid.innerHTML += `
            <div class="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden shadow-xl flex flex-col justify-between group">
                <div class="relative h-48 bg-slate-950 overflow-hidden">
                    <img src="${room.imageUrl}" ${fallbackAttr} alt="${room.title}" class="w-full h-full object-cover group-hover:scale-105 transition-transform duration-500" />
                    <span class="absolute top-3 left-3 px-2.5 py-1 rounded-full text-[10px] font-mono font-bold bg-slate-950/85 text-emerald-400 border border-emerald-500/40 backdrop-blur-sm">
                        <i class="fa-solid fa-shield-check mr-1"></i>${room.badge}
                    </span>
                </div>
                <div class="p-5 space-y-3">
                    <div class="flex items-start justify-between gap-2">
                        <div>
                            <h4 class="font-bold text-white text-base">${room.title}</h4>
                            <p class="text-[11px] font-mono text-slate-400">${room.s3Key}</p>
                        </div>
                        <div class="text-right">
                            <span class="text-lg font-extrabold text-amber-400 font-mono">$${room.price}</span>
                            <span class="block text-[10px] text-slate-400">/ night</span>
                        </div>
                    </div>
                    <button onclick="openBookingModal('${room.title.replace(/'/g, "\\'")}', ${room.price})"
                        class="w-full py-2.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs transition-all">
                        Book This Suite
                    </button>
                </div>
            </div>
        `;
    });

    widgetsGrid.innerHTML = '';
    if (HOTEL_STATE.widgets.length === 0) {
        widgetsGrid.innerHTML = `
            <div class="col-span-2 p-6 rounded-2xl bg-slate-900 border border-slate-800 text-xs text-slate-400 font-mono flex items-center justify-between">
                <span>No custom partner widgets published yet. Clean widgets uploaded in Owner Studio appear here once Gatekeeper promotes them!</span>
                <button onclick="switchHotelView('owner')" class="px-3 py-1.5 rounded-lg bg-cyan-600 text-white font-bold">Deploy Widget</button>
            </div>
        `;
    } else {
        HOTEL_STATE.widgets.forEach(w => {
            widgetsGrid.innerHTML += `
                <div class="bg-slate-900 border border-cyan-500/30 rounded-2xl p-4 flex items-center justify-between gap-4">
                    <div class="flex items-center gap-3">
                        <div class="h-10 w-10 rounded-xl bg-cyan-500/15 border border-cyan-500/30 text-cyan-400 flex items-center justify-center">
                            <i class="fa-solid fa-puzzle-piece"></i>
                        </div>
                        <div>
                            <div class="font-bold text-white text-sm">${w.title}</div>
                            <div class="text-[11px] font-mono text-slate-400">${w.category} • <code>${w.s3Key}</code></div>
                        </div>
                    </div>
                    <span class="px-2.5 py-1 rounded-full text-[10px] font-mono font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                        ${w.status} (${w.score}/100)
                    </span>
                </div>
            `;
        });
    }
}

function updateStats() {
    const published = HOTEL_STATE.uploads.filter(u => u.status === 'PROMOTED_CLEAN').length;
    const blocked = HOTEL_STATE.uploads.filter(u =>
        u.status === 'QUARANTINED_SUSPICIOUS' ||
        u.status === 'BLOCKED_MALICIOUS' ||
        u.status === 'QUARANTINED_CSP_RUNTIME'
    ).length;

    document.getElementById('statPublishedCount').innerText = published;
    document.getElementById('statBlockedCount').innerText = blocked;
    document.getElementById('liveRoomsCountBadge').innerText = HOTEL_STATE.rooms.length + DEFAULT_ROOMS.length;
}

// ==============================================================================
// 6B. BROWSER CSP RUNTIME ENFORCEMENT & CLOSED-LOOP IMMUNE AUTO-QUARANTINE
// ==============================================================================
const CSP_TRACKER = {
    executingWidget: null,
    executedIds: new Set(),
    handledKeys: new Set()
};

function executeActiveHotelWidgets(forceRerun = false) {
    const mountEl = document.getElementById('promoWidgetLiveMount');
    const jsWidgets = HOTEL_STATE.widgets.filter(w => w.s3Key.toLowerCase().endsWith('.js'));

    if (jsWidgets.length === 0) {
        if (mountEl) mountEl.classList.add('hidden');
        return;
    }

    if (mountEl) mountEl.classList.remove('hidden');

    jsWidgets.forEach(w => {
        if (!forceRerun && CSP_TRACKER.executedIds.has(w.id)) return;
        CSP_TRACKER.executedIds.add(w.id);
        CSP_TRACKER.executingWidget = w;

        const scriptEl = document.createElement('script');
        if (w.scriptText) {
            const blob = new Blob([w.scriptText], { type: 'application/javascript' });
            scriptEl.src = URL.createObjectURL(blob);
        } else if (w.cdnUrl) {
            scriptEl.src = w.cdnUrl;
        } else {
            return;
        }
        document.body.appendChild(scriptEl);
    });
}

// Native Browser CSP Violation Listener (Fires when any script violates connect-src / script-src)
document.addEventListener('securitypolicyviolation', async (event) => {
    const blockedUri = event.blockedURI || 'unknown';
    const violatedDirective = event.violatedDirective || event.effectiveDirective || 'connect-src';

    // Determine which active widget triggered the violation
    let offendingWidget = CSP_TRACKER.executingWidget;
    if (!offendingWidget && event.sourceFile && !event.sourceFile.startsWith('blob:')) {
        const matched = HOTEL_STATE.widgets.find(w => event.sourceFile.includes(w.s3Key));
        if (matched) offendingWidget = matched;
    }

    if (!offendingWidget) return;
    const s3Key = offendingWidget.s3Key;

    // Prevent duplicate reports for the same widget instance
    if (CSP_TRACKER.handledKeys.has(s3Key)) return;
    CSP_TRACKER.handledKeys.add(s3Key);

    const alertEl = document.getElementById('guestCspRuntimeAlert');
    if (alertEl) {
        alertEl.classList.remove('hidden');
        alertEl.className = 'rounded-2xl border p-5 space-y-2 text-xs font-mono bg-rose-950/35 border-rose-500/50 text-rose-200';
        alertEl.innerHTML = `
            <div class="flex items-center justify-between gap-2">
                <span class="font-bold text-sm text-rose-400 flex items-center gap-2">
                    <i class="fa-solid fa-shield-virus"></i> BROWSER CSP INTERCEPTED RUNTIME EXFILTRATION!
                </span>
                <span class="px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/30 text-[10px]">
                    ${violatedDirective}
                </span>
            </div>
            <p class="text-slate-300">
                Widget <strong>${s3Key}</strong> passed upload checks but attempted an unauthorized runtime request to
                <code class="text-rose-300">${blockedUri}</code>. The browser blocked it immediately.
            </p>
            <div id="cspImmuneSyncStatus" class="text-cyan-300">
                <i class="fa-solid fa-spinner fa-spin mr-1.5"></i> Triggering Closed-Loop Edge Immune System (Quarantining from Production S3)...
            </div>
        `;
    }

    initAws();
    const cfDomain = HOTEL_STATE.aws.cloudFrontDomain || 'cdn.luxestay.local';
    const cspReport = {
        "csp-report": {
            "document-uri": window.location.href,
            "violated-directive": violatedDirective,
            "blocked-uri": blockedUri,
            "source-file": `https://${cfDomain}/${s3Key}`
        }
    };

    let immuneResult = null;
    const statusLine = document.getElementById('cspImmuneSyncStatus');

    if (HOTEL_STATE.aws.immuneEndpointUrl) {
        try {
            const resp = await fetch(HOTEL_STATE.aws.immuneEndpointUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(cspReport)
            });
            immuneResult = await resp.json();
            if (statusLine) {
                statusLine.className = 'text-emerald-400 font-bold';
                statusLine.innerHTML = `✅ AWS Immune Lambda Quarantined "${s3Key}" (${immuneResult.case_id || 'Quarantined'}), Purged CloudFront Cache & Blacklisted SHA-256!`;
            }
        } catch (err) {
            if (statusLine) {
                statusLine.className = 'text-amber-300';
                statusLine.innerHTML = `⚠️ Browser blocked the attack, but Immune Lambda URL call failed: ${err.message}`;
            }
        }
    } else if (statusLine) {
        statusLine.className = 'text-amber-300';
        statusLine.innerHTML = `⚠️ Browser CSP blocked the attack locally! Add your <strong>Immune Lambda Function URL</strong> in <strong>AWS Connect</strong> to auto-quarantine it in AWS S3 & DynamoDB.`;
    }

    // Remove the offending widget from the active Guest Storefront
    HOTEL_STATE.widgets = HOTEL_STATE.widgets.filter(w => w.s3Key !== s3Key);
    localStorage.setItem('ls_hotel_widgets', JSON.stringify(HOTEL_STATE.widgets));

    const mountEl = document.getElementById('promoWidgetLiveMount');
    if (mountEl) mountEl.classList.add('hidden');

    // Flag the upload in the Partner Upload Ledger as Runtime CSP Quarantined
    const uploadEntry = HOTEL_STATE.uploads.find(u => u.filename === s3Key && u.status === 'PROMOTED_CLEAN');
    if (uploadEntry) {
        uploadEntry.status = 'QUARANTINED_CSP_RUNTIME';
        uploadEntry.riskScore = 100;
        uploadEntry.caseId = immuneResult?.case_id || 'CSP-RUNTIME';
        localStorage.setItem('ls_hotel_uploads', JSON.stringify(HOTEL_STATE.uploads));
    }

    renderGuestStorefront();
    renderUploadHistory();
    updateStats();
});

// ==============================================================================
// 7. BOOKING MODAL
// ==============================================================================
function openBookingModal(title, price) {
    HOTEL_STATE.activeBookingRoom = { title, price };
    document.getElementById('bookingModalBody').innerHTML = `
        <div class="p-4 rounded-2xl bg-slate-950 border border-slate-800 space-y-2">
            <div class="font-bold text-white text-sm">${title}</div>
            <div class="text-slate-400 font-mono">3 Nights • Dec 15 – Dec 18 • <strong>$${price * 3} Total</strong></div>
            <div class="text-[11px] text-emerald-400 font-mono"><i class="fa-solid fa-shield-check mr-1"></i>Protected checkout session (Zero unauthorized scripts allowed)</div>
        </div>
        <div>
            <label class="text-slate-400 block mb-1 font-mono">Guest Full Name</label>
            <input type="text" id="guestBookingName" placeholder="Alex Mercer" class="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-slate-200" />
        </div>
    `;
    document.getElementById('bookingModal').classList.remove('hidden');
}

function closeBookingModal() {
    document.getElementById('bookingModal').classList.add('hidden');
}

function confirmReservation() {
    const name = document.getElementById('guestBookingName')?.value.trim() || 'Guest';
    closeBookingModal();
    alert(`🎉 Reservation confirmed for ${name} at "${HOTEL_STATE.activeBookingRoom.title}"!`);
}

// ==============================================================================
// 8. INITIALIZATION
// ==============================================================================
window.addEventListener('DOMContentLoaded', () => {
    applyTheme(HOTEL_STATE.theme);
    initAws();
    setupDropZone('roomDropZone', 'roomFileInput', 'room');
    setupDropZone('widgetDropZone', 'widgetFileInput', 'widget');
    renderUploadHistory();
    renderGuestStorefront();
    updateStats();
});

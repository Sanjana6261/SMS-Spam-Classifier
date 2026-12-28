from flask import Flask, render_template, request, session, Response, jsonify
import joblib
import re
import nltk
import csv
import io
import hashlib
from nltk.corpus import stopwords
from flask import redirect, url_for
from datetime import datetime

try:
    STOPWORDS = set(stopwords.words('english'))
except LookupError:
    nltk.download('stopwords', quiet=True)
    STOPWORDS = set(stopwords.words('english'))

app = Flask(__name__)
app.secret_key = 'spam_classifier_secret'

model = joblib.load('spam_model.pkl')
vectorizer = joblib.load('vectorizer.pkl')
tfidf_transformer = joblib.load('tfidf_transformer.pkl')

SIGNAL_RULES = [
    ('Prize bait', r'\b(win|winner|won|prize|reward|gift|bonus|lottery|jackpot|congratulations|selected|chosen|claim|won)\b', ''),
    ('Urgency pressure', r'\b(urgent|immediately|now|today|limited|expire|expires|last chance|act fast|hurry|soon|quickly|without delay)\b', ''),
    ('Link present', r'(https?://|www\.|bit\.ly|tinyurl|click here|tap here|verify now)', ''),
    ('Money request', r'(\$|rs\.?|inr|\u20b9|\b(pay|payment|send|transfer|credit|amount|due|bill|fees|pay now)\b)', ''),
    ('Account threat', r'\b(blocked|suspended|verify kyc|security alert|frozen|deactivated|suspicious activity)\b', ''),
    ('Phone callback', r'(\+91[\s-]?\d{10}|\+?\d{1,3}[\s-]?\d[\d\s-]{6,}\d)', ''),
    ('OTP or code', r'\b(otp|one[- ]?time|pin|verification code|passcode|transaction code)\b', ''),
    ('Job offer', r'\b(job|vacancy|hiring|internship|earn|salary|work from home|government job)\b', ''),
    ('Delivery scam', r'\b(delivery|parcel|courier|post|refund|return|undelivered|pay to receive)\b', ''),
   ('Government impersonation', r'\b(govt|government|income tax|itr|pan|aadhaar|pm|pmkisan|ministry|official notice)\b', ''),
]
SAFE_PLAYBOOK = {
    'Spam': [
        'Do not tap links or call numbers from this SMS.',
        'Verify the sender from the official app or website.',
        'Block and report the sender if the message is unexpected.'
    ],
    'Ham': [
        'Still verify links before opening them.',
        'Avoid sharing OTPs, PINs, or passwords in replies.',
        'Keep this message if it is part of an expected conversation.'
    ]
}

REWRITE_PATTERNS = [
    (r'https?://\S+|www\.\S+', '[link removed]'),
    (r'\+?\d[\d\s-]{7,}\d', '[phone number removed]'),
    (r'\b(urgent|immediately|now|today|limited|expire|expires|last chance|act fast)\b', '[pressure word removed]'),
    (r'\b(otp|one time|code|pin|password)\b', '[sensitive code word removed]')
]

def preprocess_text(text):
    text = re.sub(r'[^a-zA-Z]', ' ', text)
    text = text.lower()
    words = text.split()
    words = [w for w in words if w not in STOPWORDS]
    return ' '.join(words)

def detect_signals(message):
    matches = []

    for name, pattern, reason in SIGNAL_RULES:
        if re.search(pattern, message, flags=re.IGNORECASE):
            matches.append({
                'name': name,
                'reason': reason
            })

    return matches

def forensic_metrics(message):
    chars = len(message)
    uppercase = sum(1 for char in message if char.isupper())
    digits = sum(1 for char in message if char.isdigit())
    links = len(re.findall(r'https?://\S+|www\.\S+', message, flags=re.IGNORECASE))
    phones = len(re.findall(r'\+?\d[\d\s-]{7,}\d', message))
    currency = len(re.findall(r'\$|rs\.?|inr|\u20b9', message, flags=re.IGNORECASE))

    return {
        'links': links,
        'phones': phones,
        'currency_refs': currency,
        'uppercase_ratio': round((uppercase / chars) * 100, 1) if chars else 0,
        'digit_ratio': round((digits / chars) * 100, 1) if chars else 0
    }

def extract_model_clues(cleaned_text, limit=5):
    words = [word for word in cleaned_text.split() if word in vectorizer.vocabulary_]
    clues = []

    if not hasattr(model, 'feature_log_prob_'):
        return clues

    for word in sorted(set(words)):
        index = vectorizer.vocabulary_[word]
        spam_weight = model.feature_log_prob_[1][index]
        ham_weight = model.feature_log_prob_[0][index]
        score = round(float(spam_weight - ham_weight), 3)

        clues.append({
            'word': word,
            'score': score,
            'leans': 'spam' if score > 0 else 'ham'
        })

    clues.sort(key=lambda item: abs(item['score']), reverse=True)
    return clues[:limit]

def privacy_score(message, signals):
    score = 100
    penalties = {
        'Link present': 18,
        'Phone callback': 14,
        'OTP or code': 24,
        'Account threat': 18,
        'Money request': 12
    }

    for signal in signals:
        score -= penalties.get(signal['name'], 7)

    if len(message) < 25:
        score -= 6

    return max(0, min(100, score))

# ==================== NEW FUNCTION (as requested) ====================
def sender_trust_score(signals):
    score = 100

    for signal in signals:
        if signal['name'] == 'Link present':
            score -= 25
        elif signal['name'] == 'OTP or code':
            score -= 30
        elif signal['name'] == 'Account threat':
            score -= 20
        elif signal['name'] == 'Phone callback':
            score -= 15
        elif signal['name'] == 'Money request':
            score -= 10

    return max(0, score)
# =====================================================================

def message_fingerprint(message):
    normalized = re.sub(r'\s+', ' ', message.lower()).strip()
    return hashlib.sha1(normalized.encode('utf-8')).hexdigest()[:10].upper()

def rewrite_safely(message):
    rewritten = message

    for pattern, replacement in REWRITE_PATTERNS:
        rewritten = re.sub(pattern, replacement, rewritten, flags=re.IGNORECASE)

    rewritten = re.sub(r'\s+', ' ', rewritten).strip()
    return rewritten

def attack_storyline(signals, label):
    signal_names = {signal['name'] for signal in signals}

    # Default values
    hook = 'No obvious bait was found.'
    pressure = 'No strong pressure tactic was detected.'
    action = 'No risky next step was requested.'

    # ==================== HOOK (What is the bait) ====================
    if 'Prize bait' in signal_names:
        hook = 'Hook: the SMS tries to attract attention with money, reward, or prize.'
    elif 'Account threat' in signal_names:
        hook = 'Hook: the SMS uses account fear to make the message feel important.'
    elif 'Government impersonation' in signal_names:
        hook = 'Hook: impersonates government or official authority.'
    elif 'Job offer' in signal_names:
        hook = 'Hook: offers a job or earning opportunity.'
    elif 'Delivery scam' in signal_names:
        hook = 'Hook: fake delivery or parcel notification.'
    elif label == 'Spam' and signal_names:
        hook = 'Hook: the wording matches common spam patterns.'

    # ==================== PRESSURE (Why act fast) ====================
    if 'Urgency pressure' in signal_names or 'Shouting' in signal_names:
        pressure = 'Pressure: it tries to rush your decision before you can verify it.'
    elif 'Account threat' in signal_names:
        pressure = 'Pressure: it suggests something bad may happen to your account.'
    elif 'OTP or code' in signal_names:
        pressure = 'Pressure: creates fear around account security or verification.'

    # ==================== ACTION (What they want you to do) ====================
    if 'Link present' in signal_names:
        action = 'Action: it wants you to open a link, which is the highest-risk step.'
    elif 'Phone callback' in signal_names:
        action = 'Action: it pushes you toward calling an unknown phone number.'
    elif 'OTP or code' in signal_names:
        action = 'Action: it mentions sensitive codes that should never be shared.'
    elif 'Money request' in signal_names:
        action = 'Action: it asks for payment or money transfer.'

    return [hook, pressure, action]

def scam_category(signals, label):
    signal_names = {signal['name'] for signal in signals}
    signal_count = len(signals)

    # === COMPLETELY SAFE ===
    if label == 'Ham' and signal_count == 0:
        return 'Normal Message'

    # === CRITICAL SCAMS (Highest Priority) ===
    if 'OTP or code' in signal_names and ('Account threat' in signal_names or 'Link present' in signal_names):
        return 'OTP Theft'

    if {'Prize bait', 'Link present'} <= signal_names:
        return 'Prize Scam'

    if 'Link present' in signal_names and 'Account threat' in signal_names:
        return 'Bank Phishing'

    if 'Delivery scam' in signal_names and ('Money request' in signal_names or 'Link present' in signal_names):
        return 'Delivery Scam'

    if 'Phone callback' in signal_names and ('Money request' in signal_names or 'Account threat' in signal_names):
        return 'Callback Scam'

    # === HIGH RISK ===
    if 'Government impersonation' in signal_names and ('Job offer' in signal_names or 'Prize bait' in signal_names):
        return 'Government Job Scam'

    if 'Account threat' in signal_names and 'Link present' in signal_names:
        return 'Account Phishing'

    if 'Job offer' in signal_names and ('Urgency pressure' in signal_names or 'Money request' in signal_names):
        return 'Fake Job Offer'

    # === MEDIUM RISK ===
    if 'Prize bait' in signal_names:
        return 'Prize Scam'

    if 'Delivery scam' in signal_names:
        return 'Delivery Scam'

    if 'Government impersonation' in signal_names:
        return 'Government Impersonation'

    if 'Job offer' in signal_names:
        return 'Fake Job Offer'

    if 'Money request' in signal_names and 'Urgency pressure' in signal_names:
        return 'Payment Pressure Scam'

    if 'Link present' in signal_names and signal_count >= 2:
        return 'Suspicious Link'

    if 'Urgency pressure' in signal_names and signal_count >= 2:
        return 'Urgency Scam'

    if 'Phone callback' in signal_names:
        return 'Callback Scam'

    # === FALLBACK ===
    if label == 'Spam':
        return 'General Spam'
    
    if signal_count >= 3:
        return 'Highly Suspicious'
    
    if signal_count >= 1:
        return 'Suspicious Message'

    return 'Normal Message'
def build_threat_profile(message, cleaned, label, spam_prob, ham_prob):
    signals = detect_signals(message)
    score = privacy_score(message, signals)
    trust_score = sender_trust_score(signals)  # Added as requested
    clue_words = extract_model_clues(cleaned)
    metrics = forensic_metrics(message)
    signal_names = {signal['name'] for signal in signals}

    if spam_prob >= 85 or {'OTP or code', 'Account threat', 'Link present'}.issubset(signal_names):
        tier = 'Critical'
        tier_note = 'High danger: strong spam confidence or a sensitive account/code pattern.'
    elif spam_prob >= 65 or len(signals) >= 3:
        tier = 'Elevated'
        tier_note = 'Needs attention: several scam signals or high spam confidence were found.'
    elif spam_prob >= 45 or signals:
        tier = 'Watch'
        tier_note = 'Worth checking: at least one caution signal appeared.'
    else:
        tier = 'Calm'
        tier_note = 'Low risk: no major scam signal was detected in the latest scan.'

    return {
        'signals': signals,
        'clues': clue_words,
        'privacy_score': score,
        'trust_score': trust_score,  # Added as requested
        'risk_tier': tier,
        'tier_note': tier_note,
        'signal_count': len(signals),
        'word_count': len(message.split()),
        'char_count': len(message),
        'fingerprint': message_fingerprint(message),
        'metrics': metrics,
        'rewrite': rewrite_safely(message),
        'storyline': attack_storyline(signals, label),
        'category': scam_category(signals, label),
        'playbook': SAFE_PLAYBOOK[label],
        'summary': make_summary(label, spam_prob, ham_prob, signals)
    }

def analyze_message(message):
    cleaned = preprocess_text(message)
    vect = vectorizer.transform([cleaned])
    tfidf_vect = tfidf_transformer.transform(vect)

    prediction = model.predict(tfidf_vect)[0]
    probability = model.predict_proba(tfidf_vect)[0]

    spam_prob = round(probability[1] * 100, 1)
    ham_prob = round(probability[0] * 100, 1)
    result = "Spam" if prediction == 1 else "Ham"
    profile = build_threat_profile(message, cleaned, result, spam_prob, ham_prob)

    return {
        'scan_id': hashlib.sha1(f'{message}{datetime.now().isoformat()}'.encode('utf-8')).hexdigest()[:12],
        'text': message,
        'label': result,
        'spam_prob': spam_prob,
        'ham_prob': ham_prob,
        'timestamp': datetime.now().strftime('%I:%M %p'),
        'feedback': '',
        **profile
    }

def make_summary(label, spam_prob, ham_prob, signals):
    if label == 'Spam':
        if signals:
            signal_names = ', '.join(signal['name'].lower() for signal in signals[:2])
            return f'Marked spam with {spam_prob}% confidence because it shows {signal_names}.'
        return f'Marked spam with {spam_prob}% confidence based on the model language pattern.'

    if signals:
        signal_word = 'signal' if len(signals) == 1 else 'signals'
        return f'Marked safe with {ham_prob}% confidence, but {len(signals)} caution {signal_word} need a quick check.'

    return f'Marked safe with {ham_prob}% confidence and no major scam signals were detected.'

def normalize_history(messages):
    normalized = []
    required_fields = {
        'summary',
        'metrics',
        'fingerprint',
        'rewrite',
        'storyline',
        'tier_note',
        'category',
        'scan_id',
        'feedback',
        'trust_score'  # Added for backward compatibility
    }

    for item in messages:
        if required_fields.issubset(item.keys()):
            normalized.append(item)
            continue

        message = item.get('text', '')
        label = item.get('label', 'Ham')
        spam_prob = item.get('spam_prob', 0)
        ham_prob = item.get('ham_prob', 0)
        profile = build_threat_profile(message, preprocess_text(message), label, spam_prob, ham_prob)

        normalized.append({
            **item,
            'scan_id': item.get('scan_id', hashlib.sha1(message.encode('utf-8')).hexdigest()[:12]),
            'timestamp': item.get('timestamp', ''),
            'feedback': item.get('feedback', ''),
            **profile
        })

    return normalized

@app.route('/', methods=['GET', 'POST'])
def index():
    if 'messages' not in session:
        session['messages'] = []
    else:
        session['messages'] = normalize_history(session['messages'])
        session.modified = True

    if request.method == 'POST':
        message = request.form.get('message', '').strip()

        if not message:
            return redirect(url_for('index'))

        scan_mode = request.form.get('scan_mode', 'single')
        batch_messages = [message]

        if scan_mode == 'batch':
            batch_messages = [line.strip() for line in message.splitlines() if line.strip()]

        for sms in batch_messages[:25]:
            session['messages'].append(analyze_message(sms))

        session.modified = True

        return redirect(url_for('index'))

    return render_template('index.html', messages=session['messages'])

@app.route('/clear')
def clear_history():
    session['messages'] = []
    session.modified = True
    return redirect(url_for('index'))

@app.route('/delete/<scan_id>')
def delete_scan(scan_id):
    messages = normalize_history(session.get('messages', []))
    session['messages'] = [
        item for item in messages
        if item.get('scan_id') != scan_id
    ]
    session.modified = True
    return redirect(url_for('index'))

@app.route('/feedback/<scan_id>/<value>')
def feedback(scan_id, value):
    allowed = {'correct', 'wrong', 'actually_spam', 'actually_safe'}

    if value not in allowed:
        return redirect(url_for('index'))

    messages = normalize_history(session.get('messages', []))

    for item in messages:
        if item.get('scan_id') == scan_id:
            item['feedback'] = value
            break

    session['messages'] = messages
    session.modified = True
    return redirect(url_for('index'))

@app.route('/report/<scan_id>')
def report(scan_id):
    messages = normalize_history(session.get('messages', []))
    selected = next((item for item in messages if item.get('scan_id') == scan_id), None)

    if not selected:
        return redirect(url_for('index'))

    return render_template('report.html', item=selected)

@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    payload = request.get_json(silent=True) or {}
    message = str(payload.get('message', '')).strip()

    if not message:
        return jsonify({'error': 'message is required'}), 400

    return jsonify(analyze_message(message))

@app.route('/export')
def export_csv():
    messages = session.get('messages', [])

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(['Message', 'Prediction', 'Category', 'Feedback', 'Spam Probability (%)', 'Ham Probability (%)', 'Risk Tier', 'Privacy Score', 'Trust Score', 'Fingerprint', 'Signals', 'Safe Rewrite'])

    for msg in messages:
        writer.writerow([
            msg['text'],
            msg['label'],
            msg.get('category', ''),
            msg.get('feedback', ''),
            msg['spam_prob'],
            msg['ham_prob'],
            msg.get('risk_tier', ''),
            msg.get('privacy_score', ''),
            msg.get('trust_score', ''),  # Added as requested
            msg.get('fingerprint', ''),
            ', '.join(signal['name'] for signal in msg.get('signals', [])),
            msg.get('rewrite', '')
        ])

    output.seek(0)

    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=spam_results.csv'}
    )

if __name__ == '__main__':
    app.run(debug=True)
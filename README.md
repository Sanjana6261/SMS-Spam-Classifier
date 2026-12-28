# SMS Spam Classifier

An NLP and Machine Learning-based web application that detects whether an SMS message is **Spam** or **Ham (Legitimate)** using text classification.

## Overview

The SMS Spam Classifier analyzes the content of SMS messages and predicts whether a message is potentially spam or legitimate. It uses Natural Language Processing (NLP) techniques and a Multinomial Naive Bayes machine learning algorithm to classify messages.

The application provides a simple web interface built with Flask, allowing users to analyze individual messages as well as multiple messages.

## Features

- **SMS Classification:** Predicts whether a message is Spam or Ham.
- **Single Message Analysis:** Analyze individual SMS messages.
- **Batch Analysis:** Process multiple messages together.
- **Text File Import:** Upload text files for message analysis.
- **Threat Indicators:** Identify suspicious signals in messages.
- **Risk Assessment:** Display risk-related information for analyzed messages.
- **CSV Export:** Export analysis results for further use.
- **Interactive Dashboard:** View and filter classification results.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Web application framework |
| Scikit-learn | Machine learning model |
| NLTK | Natural Language Processing |
| NLP | Text preprocessing and analysis |
| Multinomial Naive Bayes | SMS classification |
| TF-IDF | Text feature representation |
| HTML, CSS, JavaScript | Frontend interface |

## Machine Learning Workflow

1. **Data Collection:** SMS messages are used as training data.
2. **Text Preprocessing:** Clean and prepare message text for analysis.
3. **Feature Extraction:** Convert text into numerical features using TF-IDF.
4. **Model Training:** Train a Multinomial Naive Bayes classifier.
5. **Prediction:** Classify new SMS messages as Spam or Ham.
6. **Result Display:** Show predictions through the Flask web application.

## Project Structure

```text
SMS-Spam-Classifier/
│
├── app.py
├── train_model.py
├── requirements.txt
├── spam.csv
├── spam_model.pkl
├── vectorizer.pkl
├── tfidf_transformer.pkl
├── report.html
│
├── templates/
│   ├── index.html
│   └── report.html
│
└── README.md
```

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Sanjana6261/SMS-Spam-Classifier.git
```

### 2. Navigate to the Project Directory

```bash
cd SMS-Spam-Classifier
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Virtual Environment

For Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the Application

```bash
python app.py
```

### 7. Open in Browser

Visit:

```text
http://127.0.0.1:5000
```

## Model Files

The repository includes pre-trained machine learning artifacts:

- `spam_model.pkl` – Trained classification model.
- `vectorizer.pkl` – Text vectorizer.
- `tfidf_transformer.pkl` – TF-IDF transformer.

## Future Enhancements

- Improve classification accuracy through model optimization.
- Support additional languages.
- Enhance detection of phishing and fraudulent messages.
- Integrate more advanced NLP techniques.

## Author

**Sanjana Kushwah**

B.Tech – Information Technology (AI & ML)  
Amity University Madhya Pradesh

GitHub: [Sanjana6261](https://github.com/Sanjana6261)

---

*This project demonstrates the practical application of Machine Learning, NLP, and Flask for SMS spam detection.*
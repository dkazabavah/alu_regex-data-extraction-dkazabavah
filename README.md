# alu_regex-data-extraction-dkazabavah

This program extracts structured data from raw text returned by an API using regular expressions (regex).
It outputs results in clean JSON and demonstrates basic security awareness.

## Data types extracted
- Email addresses
- URLs (http/https only)
- Phone numbers 
- Credit card numbers
- Time formats
- Currency amounts

## Edge cases handled
- Multiple formats (phone numbers and time formats)
- Mixed punctuation and spacing in real text
- Duplicate matches removed

## Security awareness
- Input is treated as untrusted
- Unsafe URL schemes like `javascript:` are ignored
- Encoded newline injection in URLs (%0a, %0d) is ignored
- Sensitive values are protected by redacting emails, phone numbers, and card numbers
- Extraction is limited to avoid huge output from hostile input

## How to run
Run using the sample file:
python3 main.py sample_input.txt

Or using stdin:
cat sample_input.txt | python3 main.py

The program prints JSON and also writes `sample_output.json`.


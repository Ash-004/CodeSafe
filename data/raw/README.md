# OWASP Testing Guide Data Processing

This directory contains scripts and data files for processing and analyzing the OWASP Testing Guide v4.

## Files

- `OWASP_Testing_Guide_v4.pdf` - The original PDF document
- `parse_owasp_guide.py` - Initial parser script
- `improved_owasp_parser.py` - Improved parser with better detection methods
- `count_categories.py` - Script to count categories in the parsed data
- `merge_owasp_files.py` - Script to merge multiple JSON files
- `clean_owasp_data.py` - Script to clean and standardize the data
- `analyze_owasp_data.py` - Script to analyze the data and provide insights
- `generate_owasp_report.py` - Script to generate an HTML report

## JSON Data Files

- `owasp_testing_guide_final.json` - Output from the initial parser (9 test cases)
- `owasp_testing_guide_improved.json` - Output from the improved parser (114 test cases)
- `owasp_testing_guide_merged.json` - Merged data from both parsers
- `owasp_testing_guide_cleaned.json` - Cleaned and standardized data

## Usage

1. Extract test cases from the PDF:
   ```
   python improved_owasp_parser.py
   ```

2. Count categories in the extracted data:
   ```
   python count_categories.py
   ```

3. Merge data from multiple sources:
   ```
   python merge_owasp_files.py
   ```

4. Clean and standardize the data:
   ```
   python clean_owasp_data.py
   ```

5. Analyze the data:
   ```
   python analyze_owasp_data.py
   ```

6. Generate an HTML report:
   ```
   python generate_owasp_report.py
   ```

## Results

The OWASP Testing Guide v4 contains 114 test cases across 11 categories:

- INPVAL (Input Validation): 17 cases (14.9%)
- BUSLOGIC (Business Logic): 13 cases (11.4%)
- SESS (Session Management): 13 cases (11.4%)
- CLIENT (Client-side Testing): 12 cases (10.5%)
- CONFIG (Configuration): 10 cases (8.8%)
- AUTHN (Authentication): 9 cases (7.9%)
- IDENT (Identity Management): 6 cases (5.3%)
- AUTHZ (Authorization): 5 cases (4.4%)
- CRYPST (Cryptography): 5 cases (4.4%)
- INFO (Information Gathering): 4 cases (3.5%)
- ERR (Error Handling): 2 cases (1.8%)

18 test cases were identified without proper OTG IDs and have been marked for review.

## HTML Report

An HTML report has been generated at `owasp_testing_guide_report.html` that provides a visual representation of the data with color-coding by category. 
# AI Detection Monitoring System

## 1. Project Overview

The AI Detection Monitoring System is a centralized monitoring application that combines three independent computer vision projects into one Master Dashboard.

The system includes:

1. Fire Detection System
2. Number Plate Detection System
3. Intrusion Detection System

Users can open the Master Dashboard and select any project. Each project opens its own individual dashboard.

The three applications run automatically in the background when the Master Dashboard starts.

## 2. Project Objectives

- To integrate three detection systems into one platform.
- To provide a centralized dashboard.
- To automatically start all detection applications.
- To monitor different detection activities independently.
- To maintain separate databases and detection records.
- To make project navigation simple and user-friendly.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Flask | Web application and dashboard |
| OpenCV | Image and video processing |
| YOLO | Object detection |
| EasyOCR | Number plate text recognition |
| SQLite | Database management |
| JSON | Data storage |
| HTML | Dashboard structure |
| CSS | Dashboard design |
| JavaScript | Frontend interaction |

## 4. Project Folder Structure

```text
All_Detection_Projects/
│
├── README.md
│
├── Master_Dashboard/
│   ├── app.py
│   ├── templates/
│   │   └── index.html
│   ├── static/
│   │   └── style.css
│   └── logs/
│
├── Fire_Detection_Project/
│   └── Existing fire detection files
│
├── Number_Plate_Detection_Project/
│   └── Existing number plate detection files
│
└── Intrusion_Detection_Project/
    └── Existing intrusion detection files
```

## 5. System Architecture

The system follows a centralized dashboard architecture.

- Master Dashboard: Controls the startup of all three applications.
- Fire Detection: Detects fire from video or CCTV footage.
- Number Plate Detection: Detects vehicle number plates and recognizes their text.
- Intrusion Detection: Detects movement inside a manually selected restricted area.

Each project has its own Flask application, detection process, and database.

## 6. Port Configuration

Each application uses a separate port.

| Application | Port | URL |
|---|---:|---|
| Master Dashboard | 5000 | http://127.0.0.1:5000 |
| Fire Detection | 5001 | http://127.0.0.1:5001 |
| Number Plate Detection | 5002 | http://127.0.0.1:5002 |
| Intrusion Detection | 5003 | http://127.0.0.1:5003 |

## 7. Installation

### Step 1: Install Python

Install Python and verify the installation:

```bash
python --version
```

### Step 2: Open the Project Folder

Open the project folder in VS Code.

### Step 3: Install Required Libraries

Install the dependencies required by the individual projects.

For example:

```bash
pip install flask
pip install opencv-python
pip install numpy
pip install ultralytics
pip install easyocr
```

Install any additional packages required by your existing projects.

## 8. How to Run the Project

### Step 1: Open the Terminal

Navigate to the Master Dashboard folder:

```bash
cd All_Detection_Projects/Master_Dashboard
```

### Step 2: Run Master Dashboard

Execute:

```bash
python app.py
```

The Master Dashboard automatically starts the three individual Flask applications in the background.

### Step 3: Open the Dashboard

Open your browser:

```text
http://127.0.0.1:5000
```

### Step 4: Select a Project

Choose any project from the Master Dashboard:

- Fire Detection
- Number Plate Detection
- Intrusion Detection

The selected project's individual dashboard will open.

## 9. Background Execution

The Master Dashboard uses Python's `subprocess` module to start the individual Flask applications.

The applications run as separate background processes.

Their console output and errors are stored in log files.

Example:

```text
Master_Dashboard/
└── logs/
    ├── fire_detection.log
    ├── number_plate_detection.log
    └── intrusion_detection.log
```

## 10. Database Management

Each detection project maintains its own database and data files.

- Fire Detection: Stores fire detection events.
- Number Plate Detection: Stores recognized vehicle number plates.
- Intrusion Detection: Stores restricted-area intrusion events.

The Master Dashboard does not merge or replace the individual databases.

## 11. Important Notes

- All project folders must remain inside the main project directory.
- Every Flask application must use a unique port.
- Camera or RTSP configurations must be correct.
- YOLO model files must be available at their configured locations.
- All required Python libraries must be installed.
- If a background application fails to start, check its log file.
- Stopping the Master Dashboard stops the background processes started by it.

## 12. Future Improvements

- Display all three detection summaries on the Master Dashboard.
- Add real-time detection statistics.
- Add user authentication.
- Add centralized event history.
- Add notification and alert functionality.
- Add system health and camera connection monitoring.

## 13. Conclusion

The AI Detection Monitoring System provides a centralized platform for managing three independent computer vision applications.

By using Flask and Python subprocess management, all three detection systems can start automatically in the background through a single Master Dashboard.

This makes the system easier to operate, manage, and expand in the future.

---

**

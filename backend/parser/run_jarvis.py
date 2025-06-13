#!/usr/bin/env python
import os
import subprocess
import argparse
import glob


def get_python_files(folder_path):
    """Find all Python files in the given folder recursively."""
    python_files = []
    for root, _, files in os.walk(folder_path):
        for file in files:
            if file.endswith(".py"):
                # Use forward slashes for path consistency
                file_path = os.path.join(root, file).replace("\\", "/")
                python_files.append(file_path)
    return sorted(python_files)


def get_main_python_files(folder_path):
    """Get the main Python files that should be analyzed by Jarvis."""
    # This focuses on the main application files rather than all Python files
    main_patterns = [
        "manage.py",
        "*/urls.py",
        "*/settings.py",
        "*/wsgi.py",
        "*/asgi.py",
        "*/views.py",
        "*/models.py",
        "*/apps.py",
        "*/admin.py",
    ]

    result_files = []
    for pattern in main_patterns:
        pattern_path = os.path.join(folder_path, pattern).replace("\\", "/")
        matching_files = glob.glob(pattern_path, recursive=True)
        # Convert backslashes to forward slashes
        matching_files = [f.replace("\\", "/") for f in matching_files]
        result_files.extend(matching_files)

    return sorted(result_files)


def run_jarvis(folder_path, package_name, output_file, use_main_files_only=False):
    """Run Jarvis on Python files in the folder."""
    if use_main_files_only:
        python_files = get_main_python_files(folder_path)
    else:
        python_files = get_python_files(folder_path)

    if not python_files:
        print(f"No Python files found in {folder_path}")
        return

    # Build the command
    command = ["python", "jarvis_project/Jarvis/tool/Jarvis/jarvis_cli.py"]
    command.extend(python_files)
    command.extend(
        ["--package", package_name, "--decy", "--precision", "-o", output_file]
    )

    # Print the command for debugging
    print("Executing:", " ".join(command))

    # Run the command
    try:
        subprocess.run(command, check=True)
        print(f"Jarvis successfully completed for {len(python_files)} files.")
    except subprocess.CalledProcessError as e:
        print(f"Error running Jarvis: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Run Jarvis on Python files in a folder"
    )
    parser.add_argument("folder", help="Path to the folder containing Python files")
    parser.add_argument("--package", default="", help="Package name for Jarvis")
    parser.add_argument(
        "--output",
        default="output/final_complete_callgraph.json",
        help="Output file path for Jarvis results",
    )
    parser.add_argument(
        "--main-files-only",
        action="store_true",
        help="Only process main application files (urls.py, views.py, etc.)",
    )

    args = parser.parse_args()

    run_jarvis(args.folder, args.package, args.output, args.main_files_only)


if __name__ == "__main__":
    main()

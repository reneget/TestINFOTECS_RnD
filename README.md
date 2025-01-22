# TestINFOTECS_RnD

A simple diff module in Python

## Getting Started

### Prerequisites

First install all dependencies from the requirements.txt file

```commandline
pip install -r requirements.txt
```

## Running

2 files are passed as arguments for comparison, after which the program outputs diff to standard stdout

```commandline
python3 main.py file1.log file2.log
```
You can use the **-i** flag when launching the utility, but I do not recommend doing this, the function turned out to be
very crude
```commandline
python3 main.py -i file1.log file2.log
```

## Authors

* **Sergey Kytenkin** - *one man army* - [reneget_](https://github.com/reneget)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details
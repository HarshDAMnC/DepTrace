"""Tests for requirements.txt, pyproject.toml, and package.json parsers."""

from app.parsers.manifest_parser import parse_manifest
from app.parsers.package_json import parse_package_json
from app.parsers.pyproject_toml import parse_pyproject_toml
from app.parsers.requirements_txt import parse_requirements_txt


class TestParsers:
    """Test suite for dependency manifest parsers."""

    def test_parse_requirements_txt(self):
        content = """
        # Core requirements
        fastapi==0.115.0
        uvicorn[standard]>=0.30.0
        pydantic>=2.0,<3.0 ; python_version >= '3.8'
        -r other-requirements.txt
        --index-url https://pypi.org/simple
        requests~=2.32.0 # HTTP client
        """
        items = parse_requirements_txt(content)
        names = [item.name for item in items]
        assert "fastapi" in names
        assert "pydantic" in names
        assert "requests" in names
        assert len(items) >= 3

        # Check specifier extraction
        fastapi_item = next(i for i in items if i.name == "fastapi")
        assert fastapi_item.specifier == "==0.115.0"

    def test_parse_pyproject_toml_pep621(self):
        content = """
        [project]
        name = "my-service"
        version = "0.1.0"
        dependencies = [
            "fastapi>=0.115.0",
            "httpx>=0.27.0",
        ]

        [project.optional-dependencies]
        test = [
            "pytest>=8.0.0",
        ]
        """
        items = parse_pyproject_toml(content)
        names = [item.name for item in items]
        assert "fastapi" in names
        assert "httpx" in names
        assert "pytest" in names

    def test_parse_pyproject_toml_poetry(self):
        content = """
        [tool.poetry]
        name = "demo-poetry"

        [tool.poetry.dependencies]
        python = "^3.11"
        sqlalchemy = "^2.0.30"
        alembic = ">=1.13.0"

        [tool.poetry.group.dev.dependencies]
        black = "^24.0.0"
        """
        items = parse_pyproject_toml(content)
        names = [item.name for item in items]
        assert "python" not in names
        assert "sqlalchemy" in names
        assert "alembic" in names
        assert "black" in names

    def test_parse_package_json(self):
        content = """
        {
          "name": "my-frontend",
          "dependencies": {
            "react": "^18.3.1",
            "react-dom": "^18.3.1"
          },
          "devDependencies": {
            "typescript": "^5.0.0",
            "vite": "^5.4.0"
          }
        }
        """
        items = parse_package_json(content)
        names = [item.name for item in items]
        assert "react" in names
        assert "vite" in names
        assert len(items) == 4

    def test_manifest_auto_detection(self):
        res1 = parse_manifest("requirements.txt", "fastapi>=0.100.0")
        assert res1.ecosystem == "pypi"

        res2 = parse_manifest("package.json", '{"dependencies": {"lodash": "4.17.21"}}')
        assert res2.ecosystem == "npm"

        res3 = parse_manifest("pyproject.toml", '[project]\ndependencies = ["click>=8.0"]')
        assert res3.ecosystem == "pypi"

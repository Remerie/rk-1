from typing import Optional, List, Dict
from getpass import getpass

import httpx
import pandas as pd
from pydantic import BaseModel, ConfigDict, Field



class IdentificationRow(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: int
    title: Optional[str] = Field(default=None, alias="Title")
    category: Optional[str] = Field(default=None, alias="Category")
    attack_type: Optional[str] = Field(default=None, alias="Attack Type")


class AttackDescriptionRow(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: int
    scenario_description: Optional[str] = Field(default=None, alias="Scenario Description")
    attack_steps: Optional[str] = Field(default=None, alias="Attack Steps")
    tools_used: Optional[str] = Field(default=None, alias="Tools Used")


class TargetVulnerabilityRow(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: int
    target_type: Optional[str] = Field(default=None, alias="Target Type")
    vulnerability: Optional[str] = Field(default=None, alias="Vulnerability")
    mitre_technique: Optional[str] = Field(default=None, alias="MITRE Technique")


class ImpactProtectionRow(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: int
    impact: Optional[str] = Field(default=None, alias="Impact")
    detection_method: Optional[str] = Field(default=None, alias="Detection Method")
    solution: Optional[str] = Field(default=None, alias="Solution")


class MetadataRow(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: int
    tags: Optional[str] = Field(default=None, alias="Tags")
    source: Optional[str] = Field(default=None, alias="Source")


class APIClient:
    def __init__(
        self,
        base_url: str,
        login: str,
        password: str,
        timeout: float = 30.0
    ):
        self._client = httpx.Client(
            base_url=base_url,
            auth=httpx.BasicAuth(login, password),
            timeout=timeout
        )

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self._client.close()

    def _get_json(self, path: str) -> List[Dict]:
        try:
            response = self._client.get(path)
            response.raise_for_status()

        except httpx.TimeoutException as error:
            raise RuntimeError(
                f"Превышено время ожидания: {path}"
            ) from error

        except httpx.RequestError as error:
            raise RuntimeError(
                f"Ошибка HTTP-запроса: {path}"
            ) from error

        except httpx.HTTPStatusError as error:
            status = error.response.status_code

            if status == 401:
                message = "Ошибка аутентификации"
            elif status == 403:
                message = "Отказ в доступе"
            elif status == 404:
                message = "Эндпоинт не найден"
            elif 500 <= status < 600:
                message = "Ошибка сервера"
            else:
                message = "Что-то пошло не так"

            raise RuntimeError(
                f"HTTP {status}: {message} ({path})"
            ) from error

        try:
            data = response.json()
        except ValueError as error:
            raise RuntimeError(
                f"Некорректный JSON: {path}"
            ) from error

        if not isinstance(data, list):
            raise ValueError(f"Ожидался список: {path}")

        if not data:
            raise ValueError(f"Пустой ответ сервера: {path}")

        return data

    def fetch_identification(self) -> List[IdentificationRow]:
        return [
            IdentificationRow.model_validate(row)
            for row in self._get_json("/api/identification")
        ]

    def fetch_attack_description(self) -> List[AttackDescriptionRow]:
        return [
            AttackDescriptionRow.model_validate(row)
            for row in self._get_json("/api/attack_description")
        ]

    def fetch_target_vulnerability(self) -> List[TargetVulnerabilityRow]:
        return [
            TargetVulnerabilityRow.model_validate(row)
            for row in self._get_json("/api/target_vulnerability")
        ]

    def fetch_impact_protection(self) -> List[ImpactProtectionRow]:
        return [
            ImpactProtectionRow.model_validate(row)
            for row in self._get_json("/api/impact_protection")
        ]

    def fetch_metadata(self) -> List[MetadataRow]:
        return [
            MetadataRow.model_validate(row)
            for row in self._get_json("/api/metadata")
        ]

    def fetch_all(self) -> pd.DataFrame:
        groups = [
            self.fetch_identification(),
            self.fetch_attack_description(),
            self.fetch_target_vulnerability(),
            self.fetch_impact_protection(),
            self.fetch_metadata()
        ]

        frames = []

        for group in groups:
            frame = pd.DataFrame([
                row.model_dump(by_alias=True)
                for row in group
            ])

            frames.append(frame)

        result = frames[0]

        for frame in frames[1:]:
            result = pd.merge(
                result,
                frame,
                on="id",
                how="inner",
                validate="one_to_one"
            )

        return result


def main():
    base_url = input("Адрес сервера: ")
    login = input("Логин: ")
    password = getpass("Пароль: ")

    with APIClient(base_url, login, password) as client:
        df = client.fetch_all()

    df.to_csv(
        "sql_injections_merged.csv",
        index=False,
        encoding="utf-8"
    )

    print("Файл sql_injections_merged.csv успешно сохранён.")
    print("Количество строк:", df.shape[0])
    print("Количество столбцов:", df.shape[1])


if __name__ == "__main__":
    main()
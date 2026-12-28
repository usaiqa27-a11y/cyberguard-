"""Machine Learning Lab metrics and model evaluation schemas."""

from typing import List

from pydantic import BaseModel, ConfigDict, Field


class MlModelMetric(BaseModel):
    algorithm: str
    accuracy: float
    precision: float
    recall: float
    f1Score: float = Field(alias="f1_score")
    rocAuc: float = Field(alias="roc_auc")
    latencyMs: float = Field(alias="latency_ms")
    isChampion: bool = Field(default=False, alias="is_champion")

    model_config = ConfigDict(populate_by_name=True)


class ConfusionMatrixData(BaseModel):
    truePositive: int = Field(alias="true_positive")
    falsePositive: int = Field(alias="false_positive")
    falseNegative: int = Field(alias="false_negative")
    trueNegative: int = Field(alias="true_negative")

    model_config = ConfigDict(populate_by_name=True)


class RocCurvePoint(BaseModel):
    fpr: float  # False Positive Rate (0 - 1)
    tpr: float  # True Positive Rate (0 - 1)


class FeatureImportance(BaseModel):
    feature: str
    importance: float  # 0.0 - 1.0
    description: str


class Methodology(BaseModel):
    split: str
    validation: str
    featureCount: int = Field(alias="feature_count")
    notes: str

    model_config = ConfigDict(populate_by_name=True)


class MlModuleMetricsResponse(BaseModel):
    module: str
    datasetName: str = Field(alias="dataset_name")
    datasetSize: int = Field(alias="dataset_size")
    methodology: Methodology
    models: List[MlModelMetric]
    confusionMatrix: ConfusionMatrixData = Field(alias="confusion_matrix")
    rocCurve: List[RocCurvePoint] = Field(alias="roc_curve")
    featureImportances: List[FeatureImportance] = Field(alias="feature_importances")

    model_config = ConfigDict(populate_by_name=True)

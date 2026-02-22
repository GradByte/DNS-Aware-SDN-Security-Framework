#!/usr/bin/env python3
"""
Evaluate trained ML models and generate performance reports
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import numpy as np
import joblib
import argparse
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime

from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, roc_curve, precision_recall_curve,
    confusion_matrix, classification_report
)

from src.utils.logger import setup_logger


class ModelEvaluator:
    """
    Evaluate ML models and generate comprehensive reports
    """
    
    def __init__(self, processed_dir: str = "datasets/processed", 
                 models_dir: str = "models",
                 results_dir: str = "results/evaluation"):
        self.processed_dir = Path(processed_dir)
        self.models_dir = Path(models_dir)
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        
        self.logger = setup_logger(
            "model_evaluator",
            log_file="results/logs/evaluation.log",
            level="INFO"
        )
        
        # Setup matplotlib
        plt.style.use('seaborn-v0_8-darkgrid')
        sns.set_palette("husl")
    
    def evaluate_plain_dns(self):
        """Evaluate plain DNS model"""
        self.logger.info("=" * 60)
        self.logger.info("Evaluating Plain DNS Model")
        self.logger.info("=" * 60)
        
        # Load test data
        test_df = pd.read_csv(self.processed_dir / "plain_dns_test.csv")
        feature_cols = [col for col in test_df.columns if col != 'label']
        X_test = test_df[feature_cols]
        y_test = test_df['label']
        
        # Load model
        model_data = joblib.load(self.models_dir / "plain_dns_classifier.pkl")
        model = model_data['model']
        scaler = model_data['scaler']
        
        # Scale features (preserve column names)
        X_test_scaled = pd.DataFrame(
            scaler.transform(X_test),
            columns=feature_cols,
            index=X_test.index
        )
        
        # Predictions
        y_pred = model.predict(X_test_scaled)
        y_pred_proba = model.predict_proba(X_test_scaled)[:, 1]
        
        # Calculate metrics
        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred),
            'recall': recall_score(y_test, y_pred),
            'f1_score': f1_score(y_test, y_pred),
            'roc_auc': roc_auc_score(y_test, y_pred_proba)
        }
        
        # Print metrics
        self.logger.info("\nMetrics:")
        for metric, value in metrics.items():
            self.logger.info(f"  {metric:12s}: {value:.4f}")
        
        # Classification report
        self.logger.info("\nClassification Report:")
        report = classification_report(y_test, y_pred, target_names=['Benign', 'Malicious'])
        self.logger.info("\n" + report)
        
        # Generate plots
        self._plot_confusion_matrix(y_test, y_pred, "Plain DNS", 
                                    labels=['Benign', 'Malicious'])
        self._plot_roc_curve(y_test, y_pred_proba, "Plain DNS")
        self._plot_precision_recall_curve(y_test, y_pred_proba, "Plain DNS")
        
        if hasattr(model, 'feature_importances_'):
            self._plot_feature_importance(model, feature_cols, "Plain DNS")
        
        # Save metrics
        metrics_df = pd.DataFrame([metrics])
        metrics_df.to_csv(self.results_dir / "plain_dns_metrics.csv", index=False)
        
        self.logger.info(f"\n✓ Evaluation complete. Results saved to {self.results_dir}")
        
        return metrics
    
    def evaluate_encrypted_dns(self):
        """Evaluate encrypted DNS model"""
        self.logger.info("\n" + "=" * 60)
        self.logger.info("Evaluating Encrypted DNS Model")
        self.logger.info("=" * 60)
        
        # Load test data
        test_df = pd.read_csv(self.processed_dir / "encrypted_dns_test.csv")
        feature_cols = [col for col in test_df.columns if col != 'label']
        X_test = test_df[feature_cols]
        y_test = test_df['label']
        
        # Load model
        model_data = joblib.load(self.models_dir / "encrypted_dns_classifier.pkl")
        model = model_data['model']
        scaler = model_data['scaler']
        
        # Scale features (preserve column names)
        X_test_scaled = pd.DataFrame(
            scaler.transform(X_test),
            columns=feature_cols,
            index=X_test.index
        )
        
        # Predictions
        y_pred = model.predict(X_test_scaled)
        y_pred_proba = model.predict_proba(X_test_scaled)[:, 1]
        
        # Calculate metrics
        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred),
            'recall': recall_score(y_test, y_pred),
            'f1_score': f1_score(y_test, y_pred),
            'roc_auc': roc_auc_score(y_test, y_pred_proba)
        }
        
        # Print metrics
        self.logger.info("\nMetrics:")
        for metric, value in metrics.items():
            self.logger.info(f"  {metric:12s}: {value:.4f}")
        
        # Classification report
        self.logger.info("\nClassification Report:")
        report = classification_report(y_test, y_pred, 
                                      target_names=['Benign Encrypted', 'Malicious Encrypted'])
        self.logger.info("\n" + report)
        
        # Generate plots
        self._plot_confusion_matrix(y_test, y_pred, "Encrypted DNS",
                                    labels=['Benign', 'Malicious'])
        self._plot_roc_curve(y_test, y_pred_proba, "Encrypted DNS")
        self._plot_precision_recall_curve(y_test, y_pred_proba, "Encrypted DNS")
        
        if hasattr(model, 'feature_importances_'):
            self._plot_feature_importance(model, feature_cols, "Encrypted DNS", top_n=20)
        
        # Save metrics
        metrics_df = pd.DataFrame([metrics])
        metrics_df.to_csv(self.results_dir / "encrypted_dns_metrics.csv", index=False)
        
        self.logger.info(f"\n✓ Evaluation complete. Results saved to {self.results_dir}")
        
        return metrics
    
    def _plot_confusion_matrix(self, y_true, y_pred, title, labels=None):
        """Plot confusion matrix"""
        cm = confusion_matrix(y_true, y_pred)
        
        plt.figure(figsize=(8, 6))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                   xticklabels=labels, yticklabels=labels)
        plt.title(f'Confusion Matrix - {title}')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        plt.tight_layout()
        
        filename = f"confusion_matrix_{title.lower().replace(' ', '_')}.png"
        plt.savefig(self.results_dir / filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        self.logger.info(f"  Saved: {filename}")
    
    def _plot_roc_curve(self, y_true, y_pred_proba, title):
        """Plot ROC curve"""
        fpr, tpr, _ = roc_curve(y_true, y_pred_proba)
        auc = roc_auc_score(y_true, y_pred_proba)
        
        plt.figure(figsize=(8, 6))
        plt.plot(fpr, tpr, linewidth=2, label=f'ROC Curve (AUC = {auc:.3f})')
        plt.plot([0, 1], [0, 1], 'k--', linewidth=1, label='Random Classifier')
        plt.xlim([0.0, 1.0])
        plt.ylim([0.0, 1.05])
        plt.xlabel('False Positive Rate')
        plt.ylabel('True Positive Rate')
        plt.title(f'ROC Curve - {title}')
        plt.legend(loc='lower right')
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        
        filename = f"roc_curve_{title.lower().replace(' ', '_')}.png"
        plt.savefig(self.results_dir / filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        self.logger.info(f"  Saved: {filename}")
    
    def _plot_precision_recall_curve(self, y_true, y_pred_proba, title):
        """Plot precision-recall curve"""
        precision, recall, _ = precision_recall_curve(y_true, y_pred_proba)
        
        plt.figure(figsize=(8, 6))
        plt.plot(recall, precision, linewidth=2, label='Precision-Recall Curve')
        plt.xlabel('Recall')
        plt.ylabel('Precision')
        plt.title(f'Precision-Recall Curve - {title}')
        plt.legend(loc='lower left')
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        
        filename = f"pr_curve_{title.lower().replace(' ', '_')}.png"
        plt.savefig(self.results_dir / filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        self.logger.info(f"  Saved: {filename}")
    
    def _plot_feature_importance(self, model, feature_names, title, top_n=15):
        """Plot feature importance"""
        importances = model.feature_importances_
        indices = np.argsort(importances)[::-1][:top_n]
        
        plt.figure(figsize=(10, 8))
        plt.barh(range(top_n), importances[indices])
        plt.yticks(range(top_n), [feature_names[i] for i in indices])
        plt.xlabel('Feature Importance')
        plt.title(f'Top {top_n} Feature Importance - {title}')
        plt.gca().invert_yaxis()
        plt.tight_layout()
        
        filename = f"feature_importance_{title.lower().replace(' ', '_')}.png"
        plt.savefig(self.results_dir / filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        self.logger.info(f"  Saved: {filename}")


def main():
    parser = argparse.ArgumentParser(description="Evaluate DNS security ML models")
    parser.add_argument('--processed-dir', type=str, default='datasets/processed',
                       help='Processed datasets directory')
    parser.add_argument('--models-dir', type=str, default='models',
                       help='Models directory')
    parser.add_argument('--results-dir', type=str, default='results/evaluation',
                       help='Results output directory')
    parser.add_argument('--module', type=str, choices=['plain_dns', 'encrypted_dns', 'all'], 
                       default='all', help='Which model to evaluate')
    
    args = parser.parse_args()
    
    evaluator = ModelEvaluator(args.processed_dir, args.models_dir, args.results_dir)
    
    if args.module in ['plain_dns', 'all']:
        evaluator.evaluate_plain_dns()
    
    if args.module in ['encrypted_dns', 'all']:
        evaluator.evaluate_encrypted_dns()
    
    print("\n" + "=" * 60)
    print("Model evaluation complete!")
    print("=" * 60)
    print(f"\nResults saved in: {args.results_dir}")
    print("  - Metrics: *.csv")
    print("  - Plots: *.png")


if __name__ == "__main__":
    main()


#!/usr/bin/env python3
"""
Train ML models for DNS security detection
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import numpy as np
import argparse
import joblib
from typing import Dict, Any
import warnings

# Suppress sklearn warnings
warnings.filterwarnings('ignore', category=UserWarning)
warnings.filterwarnings('ignore', category=FutureWarning)

from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score, 
    roc_auc_score, confusion_matrix, classification_report
)
import xgboost as xgb
import lightgbm as lgb

from src.utils.logger import setup_logger
import matplotlib.pyplot as plt
import seaborn as sns


class ModelTrainer:
    """
    Train and evaluate ML models for DNS security
    """
    
    def __init__(self, processed_dir: str = "datasets/processed", models_dir: str = "models"):
        self.processed_dir = Path(processed_dir)
        self.models_dir = Path(models_dir)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        
        self.logger = setup_logger(
            "model_trainer",
            log_file="results/logs/training.log",
            level="INFO"
        )
    
    def train_plain_dns_model(self) -> Dict[str, Any]:
        """Train plain DNS malicious detector"""
        self.logger.info("=" * 60)
        self.logger.info("Training Plain DNS Malicious Detector")
        self.logger.info("=" * 60)
        
        # Load data
        self.logger.info("\n1. Loading datasets...")
        train_df = pd.read_csv(self.processed_dir / "plain_dns_train.csv")
        test_df = pd.read_csv(self.processed_dir / "plain_dns_test.csv")
        
        self.logger.info(f"   Train: {len(train_df)} samples")
        self.logger.info(f"   Test: {len(test_df)} samples")
        
        # Prepare data
        feature_cols = [col for col in train_df.columns if col != 'label']
        X_train = train_df[feature_cols]
        y_train = train_df['label']
        X_test = test_df[feature_cols]
        y_test = test_df['label']
        
        # Scale features (keep as DataFrame to preserve column names)
        self.logger.info("\n2. Scaling features...")
        scaler = StandardScaler()
        X_train_scaled = pd.DataFrame(
            scaler.fit_transform(X_train),
            columns=feature_cols,
            index=X_train.index
        )
        X_test_scaled = pd.DataFrame(
            scaler.transform(X_test),
            columns=feature_cols,
            index=X_test.index
        )
        
        # Train models
        models = {}
        results = {}
        
        # Random Forest
        self.logger.info("\n3. Training Random Forest...")
        rf_model = RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2,
            max_features='sqrt',
            class_weight='balanced',
            random_state=42,
            n_jobs=-1,
            verbose=0
        )
        rf_model.fit(X_train_scaled, y_train)
        models['random_forest'] = rf_model
        results['random_forest'] = self._evaluate_model(rf_model, X_test_scaled, y_test, "Random Forest")
        
        # XGBoost
        self.logger.info("\n4. Training XGBoost...")
        xgb_model = xgb.XGBClassifier(
            n_estimators=200,
            max_depth=10,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            scale_pos_weight=1,
            gamma=0.1,
            random_state=42,
            n_jobs=-1,
            verbosity=0
        )
        xgb_model.fit(X_train_scaled, y_train)
        models['xgboost'] = xgb_model
        results['xgboost'] = self._evaluate_model(xgb_model, X_test_scaled, y_test, "XGBoost")
        
        # LightGBM
        self.logger.info("\n5. Training LightGBM...")
        lgb_model = lgb.LGBMClassifier(
            n_estimators=200,
            max_depth=15,
            learning_rate=0.1,
            num_leaves=31,
            subsample=0.8,
            colsample_bytree=0.8,
            class_weight='balanced',
            random_state=42,
            n_jobs=-1,
            verbose=-1  # Suppress warnings
        )
        lgb_model.fit(X_train_scaled, y_train)
        models['lightgbm'] = lgb_model
        results['lightgbm'] = self._evaluate_model(lgb_model, X_test_scaled, y_test, "LightGBM")
        
        # Select best model
        self.logger.info("\n6. Selecting best model...")
        best_model_name = max(results, key=lambda k: results[k]['f1_score'])
        best_model = models[best_model_name]
        
        self.logger.info(f"   Best model: {best_model_name}")
        self.logger.info(f"   F1-score: {results[best_model_name]['f1_score']:.4f}")
        
        # Save best model
        model_path = self.models_dir / "plain_dns_classifier.pkl"
        joblib.dump({
            'model': best_model,
            'scaler': scaler,
            'feature_names': feature_cols
        }, model_path)
        
        self.logger.info(f"\n✓ Model saved: {model_path}")
        
        return results
    
    def train_encrypted_dns_model(self) -> Dict[str, Any]:
        """Train encrypted DNS malicious detector"""
        self.logger.info("\n" + "=" * 60)
        self.logger.info("Training Encrypted DNS Malicious Detector")
        self.logger.info("=" * 60)
        
        # Load data
        self.logger.info("\n1. Loading datasets...")
        train_df = pd.read_csv(self.processed_dir / "encrypted_dns_train.csv")
        test_df = pd.read_csv(self.processed_dir / "encrypted_dns_test.csv")
        
        self.logger.info(f"   Train: {len(train_df)} samples")
        self.logger.info(f"   Test: {len(test_df)} samples")
        
        # Prepare data
        feature_cols = [col for col in train_df.columns if col != 'label']
        X_train = train_df[feature_cols]
        y_train = train_df['label']
        X_test = test_df[feature_cols]
        y_test = test_df['label']
        
        # Scale features (keep as DataFrame to preserve column names)
        self.logger.info("\n2. Scaling features...")
        scaler = StandardScaler()
        X_train_scaled = pd.DataFrame(
            scaler.fit_transform(X_train),
            columns=feature_cols,
            index=X_train.index
        )
        X_test_scaled = pd.DataFrame(
            scaler.transform(X_test),
            columns=feature_cols,
            index=X_test.index
        )
        
        # Train models
        models = {}
        results = {}
        
        # Random Forest
        self.logger.info("\n3. Training Random Forest...")
        rf_model = RandomForestClassifier(
            n_estimators=200,
            max_depth=25,
            min_samples_split=5,
            min_samples_leaf=2,
            max_features='sqrt',
            class_weight='balanced',
            random_state=42,
            n_jobs=-1,
            verbose=0
        )
        rf_model.fit(X_train_scaled, y_train)
        models['random_forest'] = rf_model
        results['random_forest'] = self._evaluate_model(rf_model, X_test_scaled, y_test, "Random Forest")
        
        # XGBoost
        self.logger.info("\n4. Training XGBoost...")
        xgb_model = xgb.XGBClassifier(
            n_estimators=200,
            max_depth=12,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            scale_pos_weight=1,
            gamma=0.1,
            random_state=42,
            n_jobs=-1,
            verbosity=0
        )
        xgb_model.fit(X_train_scaled, y_train)
        models['xgboost'] = xgb_model
        results['xgboost'] = self._evaluate_model(xgb_model, X_test_scaled, y_test, "XGBoost")
        
        # LightGBM
        self.logger.info("\n5. Training LightGBM...")
        lgb_model = lgb.LGBMClassifier(
            n_estimators=200,
            max_depth=18,
            learning_rate=0.1,
            num_leaves=31,
            subsample=0.8,
            colsample_bytree=0.8,
            class_weight='balanced',
            random_state=42,
            n_jobs=-1,
            verbose=-1
        )
        lgb_model.fit(X_train_scaled, y_train)
        models['lightgbm'] = lgb_model
        results['lightgbm'] = self._evaluate_model(lgb_model, X_test_scaled, y_test, "LightGBM")
        
        # Select best model
        self.logger.info("\n6. Selecting best model...")
        best_model_name = max(results, key=lambda k: results[k]['f1_score'])
        best_model = models[best_model_name]
        
        self.logger.info(f"   Best model: {best_model_name}")
        self.logger.info(f"   F1-score: {results[best_model_name]['f1_score']:.4f}")
        
        # Save best model
        model_path = self.models_dir / "encrypted_dns_classifier.pkl"
        joblib.dump({
            'model': best_model,
            'scaler': scaler,
            'feature_names': feature_cols
        }, model_path)
        
        self.logger.info(f"\n✓ Model saved: {model_path}")
        
        return results
    
    def _evaluate_model(self, model, X_test, y_test, model_name: str) -> Dict[str, float]:
        """Evaluate model performance"""
        y_pred = model.predict(X_test)
        y_pred_proba = model.predict_proba(X_test)[:, 1] if hasattr(model, 'predict_proba') else None
        
        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred, zero_division=0),
            'recall': recall_score(y_test, y_pred, zero_division=0),
            'f1_score': f1_score(y_test, y_pred, zero_division=0)
        }
        
        if y_pred_proba is not None:
            metrics['roc_auc'] = roc_auc_score(y_test, y_pred_proba)
        
        self.logger.info(f"   {model_name} Results:")
        self.logger.info(f"     Accuracy:  {metrics['accuracy']:.4f}")
        self.logger.info(f"     Precision: {metrics['precision']:.4f}")
        self.logger.info(f"     Recall:    {metrics['recall']:.4f}")
        self.logger.info(f"     F1-score:  {metrics['f1_score']:.4f}")
        if 'roc_auc' in metrics:
            self.logger.info(f"     ROC-AUC:   {metrics['roc_auc']:.4f}")
        
        return metrics


def main():
    parser = argparse.ArgumentParser(description="Train DNS security ML models")
    parser.add_argument('--processed-dir', type=str, default='datasets/processed',
                       help='Processed datasets directory')
    parser.add_argument('--models-dir', type=str, default='models',
                       help='Models output directory')
    parser.add_argument('--module', type=str, choices=['plain_dns', 'encrypted_dns', 'all'], default='all',
                       help='Which model to train')
    
    args = parser.parse_args()
    
    trainer = ModelTrainer(args.processed_dir, args.models_dir)
    
    if args.module in ['plain_dns', 'all']:
        trainer.train_plain_dns_model()
    
    if args.module in ['encrypted_dns', 'all']:
        trainer.train_encrypted_dns_model()
    
    print("\n" + "=" * 60)
    print("Model training complete!")
    print("=" * 60)
    print(f"\nTrained models saved in: {args.models_dir}")
    print("\nNext steps:")
    print("1. Start ML service: python src/ml_service/api.py")
    print("2. Start Ryu controller: sudo ryu-manager src/controller/ryu_controller.py")
    print("3. Run experiments: sudo python scripts/run_experiments.py")


if __name__ == "__main__":
    main()


"""Evaluation and testing code for ML models."""
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    confusion_matrix, accuracy_score, precision_score, 
    recall_score, f1_score, roc_curve, auc, classification_report
)
from typing import Dict, List, Tuple, Any
import os
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class ModelEvaluator:
    """Evaluate ML model performance."""
    
    def __init__(self):
        self.results = {}
    
    def evaluate_classification(self, y_true: np.ndarray, y_pred: np.ndarray, 
                               y_proba: np.ndarray = None) -> Dict[str, float]:
        """Evaluate classification performance."""
        metrics = {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, average='weighted', zero_division=0),
            'recall': recall_score(y_true, y_pred, average='weighted', zero_division=0),
            'f1_score': f1_score(y_true, y_pred, average='weighted', zero_division=0)
        }
        
        # ROC curve if probabilities provided
        if y_proba is not None:
            if len(np.unique(y_true)) == 2:  # Binary classification
                fpr, tpr, _ = roc_curve(y_true, y_proba[:, 1] if y_proba.ndim > 1 else y_proba)
                metrics['roc_auc'] = auc(fpr, tpr)
            else:  # Multi-class
                # Use one-vs-rest approach
                from sklearn.preprocessing import label_binarize
                y_true_bin = label_binarize(y_true, classes=np.unique(y_true))
                if y_proba.shape[1] == len(np.unique(y_true)):
                    metrics['roc_auc'] = auc(fpr, tpr) if 'fpr' in locals() else 0.0
        
        return metrics
    
    def plot_confusion_matrix(self, y_true: np.ndarray, y_pred: np.ndarray, 
                             class_names: List[str] = None, save_path: str = None):
        """Plot confusion matrix."""
        cm = confusion_matrix(y_true, y_pred)
        
        if class_names is None:
            class_names = [f"Class {i}" for i in range(len(np.unique(y_true)))]
        
        plt.figure(figsize=(10, 8))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                   xticklabels=class_names, yticklabels=class_names)
        plt.title('Confusion Matrix')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        
        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
            logger.info(f"Confusion matrix saved to {save_path}")
        else:
            plt.show()
        
        plt.close()
    
    def plot_roc_curve(self, y_true: np.ndarray, y_proba: np.ndarray, 
                      save_path: str = None):
        """Plot ROC curve."""
        if len(np.unique(y_true)) != 2:
            logger.warning("ROC curve only supported for binary classification")
            return
        
        fpr, tpr, thresholds = roc_curve(y_true, y_proba[:, 1] if y_proba.ndim > 1 else y_proba)
        roc_auc = auc(fpr, tpr)
        
        plt.figure(figsize=(10, 8))
        plt.plot(fpr, tpr, color='darkorange', lw=2, 
                label=f'ROC curve (AUC = {roc_auc:.2f})')
        plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--', label='Random')
        plt.xlim([0.0, 1.0])
        plt.ylim([0.0, 1.05])
        plt.xlabel('False Positive Rate')
        plt.ylabel('True Positive Rate')
        plt.title('Receiver Operating Characteristic (ROC) Curve')
        plt.legend(loc="lower right")
        
        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
            logger.info(f"ROC curve saved to {save_path}")
        else:
            plt.show()
        
        plt.close()
    
    def performance_analysis(self, y_true: np.ndarray, y_pred: np.ndarray,
                           y_proba: np.ndarray = None) -> pd.DataFrame:
        """Generate detailed performance analysis."""
        metrics = self.evaluate_classification(y_true, y_pred, y_proba)
        
        # Classification report
        report = classification_report(y_true, y_pred, output_dict=True, zero_division=0)
        
        # Create summary DataFrame
        summary = pd.DataFrame({
            'Metric': ['Accuracy', 'Precision', 'Recall', 'F1-Score'],
            'Value': [
                metrics['accuracy'],
                metrics['precision'],
                metrics['recall'],
                metrics['f1_score']
            ]
        })
        
        if 'roc_auc' in metrics:
            summary = pd.concat([
                summary,
                pd.DataFrame({'Metric': ['ROC-AUC'], 'Value': [metrics['roc_auc']]})
            ], ignore_index=True)
        
        return summary
    
    def generate_report(self, y_true: np.ndarray, y_pred: np.ndarray,
                       y_proba: np.ndarray = None, output_dir: str = 'evaluation_results'):
        """Generate complete evaluation report."""
        os.makedirs(output_dir, exist_ok=True)
        
        # Metrics
        metrics = self.evaluate_classification(y_true, y_pred, y_proba)
        logger.info("Evaluation Metrics:")
        for metric, value in metrics.items():
            logger.info(f"  {metric}: {value:.4f}")
        
        # Confusion matrix
        self.plot_confusion_matrix(y_true, y_pred, 
                                  save_path=os.path.join(output_dir, 'confusion_matrix.png'))
        
        # ROC curve (if binary)
        if y_proba is not None and len(np.unique(y_true)) == 2:
            self.plot_roc_curve(y_true, y_proba,
                              save_path=os.path.join(output_dir, 'roc_curve.png'))
        
        # Performance summary
        summary = self.performance_analysis(y_true, y_pred, y_proba)
        summary.to_csv(os.path.join(output_dir, 'performance_summary.csv'), index=False)
        
        # Classification report
        report = classification_report(y_true, y_pred, output_dict=True, zero_division=0)
        report_df = pd.DataFrame(report).transpose()
        report_df.to_csv(os.path.join(output_dir, 'classification_report.csv'))
        
        logger.info(f"Evaluation report saved to {output_dir}")

if __name__ == '__main__':
    # Example usage
    evaluator = ModelEvaluator()
    
    # Generate dummy data for demonstration
    np.random.seed(42)
    y_true = np.random.randint(0, 2, 1000)
    y_pred = np.random.randint(0, 2, 1000)
    y_proba = np.random.rand(1000, 2)
    y_proba = y_proba / y_proba.sum(axis=1, keepdims=True)
    
    # Generate report
    evaluator.generate_report(y_true, y_pred, y_proba)


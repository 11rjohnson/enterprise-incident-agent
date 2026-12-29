variable "project_id" {
  description = "Google Cloud Project ID for deploying the Enterprise Incident Agent."
  type        = string
}

variable "region" {
  description = "Primary Google Cloud region."
  type        = string
  default     = "us-central1"
}

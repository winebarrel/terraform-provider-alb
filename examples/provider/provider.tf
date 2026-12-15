terraform {
  required_providers {
    alb = {
      source = "winebarrel/alb"
    }
  }
}

provider "alb" {
  # region  = "ap-northeast-1"
  # profile = "default"
}

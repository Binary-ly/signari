terraform {
  required_providers {
    signari = {
      source = "binary-ly/signari"
    }
  }
}

variable "org_id" {
  type = string
}

provider "signari" {}

resource "signari_client" "web" {
  client_id     = "guide-web"
  org_id        = var.org_id
  display_name  = "Web application"
  redirect_uris = ["https://app.example.com/callback"]
}

resource "signari_group" "engineering" {
  org_id       = signari_client.web.org_id
  name         = "engineering"
  display_name = "Engineering"
}

resource "signari_user" "ada" {
  org_id       = signari_client.web.org_id
  email        = "ada@example.test"
  display_name = "Ada Lovelace"
}

resource "signari_group_member" "ada_engineering" {
  group_id = signari_group.engineering.id
  user_id  = signari_user.ada.id
}

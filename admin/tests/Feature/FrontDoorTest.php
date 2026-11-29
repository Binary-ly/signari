<?php

namespace Tests\Feature;

use Tests\TestCase;

class FrontDoorTest extends TestCase
{
    /**
     * The console's address answers before anybody has signed in, so a load
     * balancer's health check and a person who types the address both get a page.
     */
    public function test_the_front_door_answers(): void
    {
        $this->get('/')->assertStatus(200);
    }
}

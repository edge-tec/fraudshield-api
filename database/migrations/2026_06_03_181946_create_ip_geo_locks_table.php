<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::create('ip_geo_locks', function (Blueprint $table) {
            $table->string('ip')->primary();
            $table->string('country');
            $table->string('region');
            $table->string('city');
            $table->string('asn');
            $table->string('isp');
            $table->string('source');
            $table->float('confidence');
            $table->timestamp('locked_at');
            $table->timestamp('expires_at');
            $table->timestamps();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('ip_geo_locks');
    }
};

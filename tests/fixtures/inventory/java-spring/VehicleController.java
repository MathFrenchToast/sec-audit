class VehicleController {
  @PreAuthorize("hasRole('ADMIN')")
  @GetMapping("/vehicle/{carId}/location")
  public String getLocation(String carId) {
    return carId;
  }

  @PostMapping("/public/ping")
  public String ping() {
    return "ok";
  }
}
